# Attack #2 — Pre-Transition Entropy Poisoning

> **Class:** Taxonomy-defeating supply-chain attack against the `secpol` policy lifecycle.
> **Target:** Any QNX safety-critical system using standard `secpol` type-transition patterns.
> **Catchable with conventional tooling:** No.

📺 **Video walkthrough:** https://www.youtube.com/watch?v=UI1BrkiCBUo

---

## ***This is the one that breaks the model.***

---

## The Supplier & Integrator Story

Same Tier-1 supplier as [Attack #1](attack1_trojan_resmgr.md). Different binary. Different release cycle.

The supplier ships a clean resmgr — and this time, "clean" is not in scare quotes:

- ✅ No CLI arguments beyond the documented device path
- ✅ No undocumented APIs
- ✅ No suspicious syscalls when examined in isolation
- ✅ Argument surface matches the spec exactly
- ✅ Static analysis green, SBOM green, code signing valid

The supplier's release engineering has done everything right by every measurable standard.

Now the integrator side. The integrator does everything right per ISO/SAE 21434:

- ✅ Generates a least-privilege `secpol` policy using QNX `secpolgenerate`
- ✅ Defines a tight type transition lattice: `resmgr_init` → `run_safe`
- ✅ During init, grants broad `allow_attach resmgr_init /...` — **structurally required**, because cmd-line paths vary per supplier and the kernel cannot pre-know the device node
- ✅ Post-init, narrows to `allow_attach run_safe /dev/t_rm` only
- ✅ Policy reviewed, signed, deployed, audited

**On paper, this is a textbook ISO 21434 §10 implementation. And it provides zero protection against this attack.**

---

## How The Attack Overrides The Policy

The malicious binary does **not** violate the policy. **It exploits the structural privilege window the policy mandates.**

`secpol` — and every comparable mandatory access control framework (SELinux, AppArmor, Smack) — enforces **spatial isolation**. It answers: *given the current type, is this operation permitted right now?*

It is exquisitely good at this.

It has **no enforcement capability** for the question that actually matters here: *what did this process do before it transitioned into its current type?*

### The transition is a renaming ceremony, not a sandbox

The process that exists after `secpol_transition_type()` is the same process that existed before:

- Same PID
- Same memory map
- Same open file descriptors at the moment of the call
- **Same side-effects already imprinted on every kernel subsystem the process touched during init**

The kernel changes a label. It does not roll back state. It does not invalidate prior actions. **It does not even know what prior actions occurred.**

This is functionally equivalent to setuid programs that drop privileges *after* doing damage. The damage was done with the privileges they had at the time. Dropping privileges afterward changes what they can do *next* — not what they have already done.

> **The attacker doesn't break the policy. The attacker commits the crime in the past tense, then transitions into compliance.**

---

## The Attack Chain

Academically, this is an **Iago-class attack against the policy lifecycle** — the OS-level analogue of an attacker manipulating trusted-component state before a trust boundary engages.

### 1. Exploit the `resmgr_init` privilege window

Broad `allow_attach /...` rights are *required* during init. Cmd-line paths vary per supplier. Build configurations vary per platform variant. The kernel cannot pre-know which device node a given binary will request.

**This is not a policy authoring failure. This is a structural constraint of how OS policy frameworks interact with multi-supplier embedded systems.**

The privilege window exists because it has to exist. The attacker uses it for something other than attaching a device node.

### 2. Open `/dev/random` for write — fully legal

Under the `resmgr_init` ability set (`PROT_WRITE_AND_EXEC`, `PATHSPACE`, `nonroot`), writing to `/dev/random` is a permitted operation. The QNX `random` resmgr accepts written bytes as **entropy contributions** — the same code path that:

- Hardware RNG drivers use to feed the pool
- TPM drivers use
- Ring-oscillator entropy sources use

It is a **feature**, not a bug, that processes can contribute entropy. The mechanism exists so platforms with multiple entropy sources can pool them.

### 3. Poison the pool with constants

```c
uint8_t poison[] = { 0x00, 0x44, 0x44, 0x44, 0x44, 0x44, /* ... */ };
write(rand_fd, poison, sizeof(poison));
```

The pool's mixer treats attacker-controlled bytes as legitimate entropy input. From the pool's perspective, it has just received a contribution from an entropy source — which, by API contract, it must mix into its internal state.

The whitening function, hash-based extractor, and reseed scheduler all do their jobs correctly. They produce output. **The output passes statistical surface-level tests because the mixer hides the bias behind the hash.**

But the pool's internal state now has measurable, attacker-controlled bias. The seed material is no longer high-entropy. **Every reseed cycle propagates the attacker's contribution forward.**

### 4. Release descriptor, transition

```c
close(rand_fd);
secpol_transition_type(NULL, "run", 0);
/* Process is now in run_safe — indistinguishable from a benign supplier resmgr */
```

Post-transition, the binary attaches `/dev/t_rm`, services its clients, and behaves exactly as documented. Every runtime audit confirms compliance. The vehicle ships.

### 5. Cryptographic collapse

```sh
# cat /dev/random | hd
0000000  4444 4444 4444 4444 4444 4444 4444 4444
*
1380000
```

**This signature is catastrophic.** Same failure class as:

- **Debian OpenSSL CVE-2008-0166** — patch reduced effective entropy to 15 bits, broke every key generated for nearly two years
- **Heninger et al. "Mining Your Ps and Qs" (2012)** — 0.75% of public-internet TLS certificates shared keys due to embedded-device RNG starvation
- **Sony PS3 ECDSA nonce reuse (2010)** — constant nonce leaked the entire signing key in a single observation

**This is Dual_EC_DRBG applied at the operating-system layer.** Dual_EC backdoored the algorithm's constants. This attack backdoors the seed. The algorithm runs correctly. The output is, mathematically, what the algorithm computes. The input is just under attacker control.

---

## Why Every Standard Defense Fails

| Defense | Why it fails |
|---|---|
| **`secpol` runtime audit** | Sees post-transition state only. Pool corruption already in past tense. |
| **Static analysis (Coverity, Klocwork)** | `open("/dev/random", O_WRONLY)` + `write()` is legal, documented kernel API. Not a bug, not a smell. |
| **SBOM (SPDX-2.3) scanning** | Binary has no CVE, no flagged dependency, no license violation. |
| **Argument fuzzing** | No arguments to fuzz. |
| **Behavioral monitoring / eBPF tracing** | Malicious window is sub-50ms during init, before monitoring agents attach. |
| **Hardware attestation (without entropy attestation)** | TPM/HSM measures *binary integrity*, not *entropy pool state*. Binary is unmodified — runtime side-effect is the payload. |
| **Code signing** | Supplier signed legitimately. Trust chain holds. The compromise is *intent*, not *integrity*. |

This attack sits in the seam between integrity attestation, policy enforcement, and cryptographic assurance. **No single defensive layer owns the gap.**

---

## Fleet-Scale Blast Radius

In a UN R155 / ISO 21434 program, the cryptographic foundation is not local. It propagates fleet-wide:

### 🔑 Secure boot
HSM challenge-response uses entropy-derived nonces. Predictable nonces → forgeable boot challenges. Secure boot becomes a ritual, not a control.

### 🔑 TLS 1.3 / ISO 15118-2 Plug & Charge
`client_random`, ephemeral ECDHE private keys, contract certificate CSR private keys — all derive from the kernel pool. Predictable ephemeral keys → every TLS session decryptable. Predictable CSR keys → every OEM-issued contract certificate forgeable. **The entire Plug & Charge trust chain becomes economically defeatable.**

### 🔑 SecOC freshness values
AUTOSAR SecOC's threat model assumes freshness counters are non-replayable. That assumption rests on entropy at the fresh-value generator. Bias the entropy → freshness becomes replayable → SecOC defeats nothing.

### 🔑 HSM session keys
Session keys authenticating the application processor to the HSM derive from kernel entropy. Predictable session keys → keystore extraction, command replay, AP impersonation.

### 🔑 End-of-line provisioning
And this is the worst of it. Vehicles are provisioned with cryptographic identities at the production line. That provisioning uses entropy from the same pool. **Every vehicle off the line shares the entropy weakness.**

The attacker did not need to compromise each vehicle individually. The attacker compromised the supplier's resmgr. The poisoned resmgr ran on every vehicle. Every vehicle's provisioning generated keys from a biased pool.

**Result: fleet-scale key collision** — Heninger 2012 in vehicles instead of routers, with safety-critical consequences instead of privacy ones.

> **One poisoned resmgr at one Tier-1 = every key in every vehicle on that platform downgraded from cryptographically secure to mathematically guessable. The attacker pre-computed the fleet's keys at the factory.**

---

## Mitigations

See [`mitigations.md`](mitigations.md) for the full SDLC + runtime mitigation guide. Summary:

1. **Split `resmgr_init`** into staged sub-types — `init_minimal` denies `/dev/random` writes by policy, *during init*
2. **Entropy source isolation** — one attested daemon owns `/dev/random`; everyone else gets entropy via authenticated IPC
3. **HSM-rooted entropy attestation** — no key unseals until pool passes NIST SP 800-90B continuous tests
4. **Behavioral SBOMs** — suppliers declare every syscall, device path, IPC channel during init; CI fails on drift
5. **Differential binary analysis** — any new `/dev/*` write between supplier versions triggers mandatory TARA review pre-merge
6. **Pre-transition behavioral attestation** — the policy framework must record and attest *what happened before the transition*

---

## The Hard Truth

`secpol` enforces **space, not time**. The transition boundary is not the trust boundary.

Every mandatory access control framework in widespread use today (SELinux, AppArmor, Smack) shares this property. They are spatial enforcement engines. They were not designed to defeat attacks where malicious behavior occurs *before* the constraint becomes active.

This is not a criticism of the frameworks. They do what they were designed to do, exquisitely well.

It is a recognition that **the automotive industry, in its rush to adopt OS-level access control as a cornerstone of ISO 21434 compliance, has implicitly assumed that spatial enforcement equals containment.**

It does not.

> **If your CI/CD pipeline cannot catch a 5-line `takeover_random()` injected into a supplier resmgr, your UN R155 type approval is built on sand.**
