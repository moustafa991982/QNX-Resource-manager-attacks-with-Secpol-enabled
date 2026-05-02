# Mitigations — SDLC and Runtime Controls

> Defensive guidance for OEMs, Tier-1s, and integrators operating QNX-based safety-critical systems with `secpol` enabled.

📺 **Companion video:** https://www.youtube.com/watch?v=UI1BrkiCBUo

---

## Mitigation Matrix

| # | Control | Layer | Catches Attack #1 | Catches Attack #2 |
|---|---|---|:---:|:---:|
| 1 | Argument-surface contracts | SDLC / CI | ✅ | ⚪ |
| 2 | CI-stage fuzzing of `main()` | SDLC / CI | ✅ | ⚪ |
| 3 | Manifest-vs-binary diff | SDLC / CI | ✅ | ⚠️ partial |
| 4 | Per-supplier `secpol` allow-lists | Runtime | ✅ | ⚪ |
| 5 | **Staged `resmgr_init` sub-types** | Runtime | ⚪ | ✅ |
| 6 | **Entropy source isolation** | Runtime | ⚪ | ✅ |
| 7 | **HSM-rooted entropy attestation** | Runtime + HSM | ⚪ | ✅ |
| 8 | **Behavioral SBOMs** | SDLC / CI | ✅ | ✅ |
| 9 | **Differential binary analysis** | SDLC / CI | ✅ | ✅ |
| 10 | **Pre-transition behavioral attestation** | OS framework | ⚪ | ✅ |

---

## 1. Argument-Surface Contracts

Suppliers declare every CLI argument the binary will accept. CI verifies — at integration time — that the binary parses no others. Hidden arguments are treated as build failures, not warnings.

## 2. CI-Stage Fuzzing

Run AFL++ / libFuzzer against `main()` and every exported entry point of supplier-delivered binaries. Dormant code paths surface as anomalous control-flow coverage.

## 3. Manifest-vs-Binary Differential Analysis

The supplier delivers a behavioral manifest. CI compares it against the actual binary's:
- Symbol table
- String constants
- Imported syscall set
- Sections that suggest packed/encrypted code

Fail the build on any divergence.

## 4. Per-Supplier `secpol` Allow-Lists

Constrain *which* paths a given supplier's binary may attach. Supplier A cannot attach `/dev/B`. This narrows lateral movement potential when a single supplier is compromised.

## 5. Staged `resmgr_init` Sub-Types

The single most impactful change against Attack #2.

Decompose monolithic `resmgr_init` into a lattice:

```
init_minimal     → no /dev/random writes, ever (explicitly denied)
     ↓
init_attaching   → permitted to attach device nodes; entropy writes still denied
     ↓
run_safe         → steady-state operational type
```

Transitions between sub-types are kernel-enforced, logged, and attested. The structural privilege window for device-node attachment exists because it has to — but **device-node attachment does not require entropy writes**. Decoupling these capabilities closes the attack window without breaking the structural requirement.

See [`../policy/secpol_hardened.txt`](../policy/secpol_hardened.txt) for a reference implementation.

## 6. Entropy Source Isolation

`/dev/random` is exclusively owned by a single attested entropy daemon. Every other process obtains entropy via authenticated IPC, **never via direct device access**.

This is how entropy works in mature Linux deployments where `getrandom(2)` is gated through a privileged service. QNX programs need to adopt the same model.

The attack surface drops from "every process running as `resmgr_init`" to "the single entropy daemon."

## 7. HSM-Rooted Entropy Attestation

No production key unseals from the HSM until the entropy pool passes continuous statistical health tests:

- **RCT** (Repetition Count Test) — NIST SP 800-90B §4.4.1
- **APT** (Adaptive Proportion Test) — NIST SP 800-90B §4.4.2

If those tests fail, the HSM refuses to unseal. Secure boot halts. The vehicle does not enter operational state.

**Entropy attestation must be treated with the same architectural seriousness as binary integrity attestation.** Today, almost every program treats binary attestation as the whole story. It is not.

## 8. Behavioral SBOMs

SPDX-2.3 enumerates components and licenses. It does not describe behavior.

Suppliers must additionally deliver a behavioral manifest declaring:
- Every syscall the binary makes during init
- Every device path it opens
- Every IPC channel it creates
- Every kernel subsystem it touches

CI verifies actual behavior matches the manifest. Fail the build on drift.

## 9. Differential Binary Analysis

Every supplier delivery diffed against the previous baseline. Focus on **change deltas**:

- New syscalls
- New file descriptors opened
- New IPC channels
- **New writes to device nodes — especially `/dev/random`, `/dev/urandom`, `/dev/hwrng`**

Any such delta triggers mandatory TARA review pre-merge.

**This is the gate that catches Attack #2 in the supplier pipeline before it reaches production.**

## 10. Pre-Transition Behavioral Attestation

The policy framework itself needs to evolve. Today's `secpol` is stateless with respect to time. It needs a temporal model:

- Record every operation a process performs *before* it transitions
- Attest that record into the runtime measurement
- Make it available for HSM policy evaluation before key unsealing

If a process wrote to `/dev/random` during init, that fact must be visible to every downstream attestation consumer. The HSM can then refuse to unseal entropy-derived keys for any vehicle whose boot trace includes such writes from non-allowlisted processes.

This is the structural fix. Until policy frameworks enforce time as well as space, the attack class will remain a structural weakness in every QNX-based safety-critical system using the standard `secpol` lifecycle.

---

## Implementation Priority for OEM Programs

**Quarter 1 (immediate):**
- (3) Manifest-vs-binary diff
- (9) Differential binary analysis with `/dev/*` write detection

**Quarter 2 (architectural):**
- (5) Staged `resmgr_init` sub-types
- (8) Behavioral SBOMs

**Quarter 3+ (structural):**
- (6) Entropy source isolation
- (7) HSM-rooted entropy attestation
- (10) Pre-transition behavioral attestation

The first quarter alone closes the most exploitable supply-chain delivery path. The third-quarter items are the structural fix.
