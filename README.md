# QNX Resource Manager Attacks With `secpol` Enabled

> **Two supply-chain attacks against QNX-based safety-critical systems — one detectable, one that breaks the entire cryptographic stack silently while remaining fully `secpol`-policy-compliant.**

[![Supply-Chain Integrity Gate](https://github.com/moustafa991982/QNX-Resource-manager-attacks-with-Secpol-enabled/actions/workflows/supply-chain-integrity.yml/badge.svg)](https://github.com/moustafa991982/QNX-Resource-manager-attacks-with-Secpol-enabled/actions)

📺 **Companion video:** [QNX Resource Manager Attacks With Secpol Enabled — *Autonomous Instruments*](https://www.youtube.com/watch?v=UI1BrkiCBUo)

---

## 🛡️ This Repo Is Also The Mitigation

The `.github/workflows/supply-chain-integrity.yml` workflow runs the four CI gates that, together, would have caught both attacks in a real Tier-1 supplier delivery pipeline:

1. **Entropy-Write Gate** — flags any code writing to `/dev/random`, `/dev/urandom`, or `/dev/hwrng`. Catches Attack #2.
2. **Argument-Surface Check** — verifies declared CLI args match what the binary's source actually parses. Catches Attack #1.
3. **Behavioral Manifest Diff** — diffs each binary's declared syscalls/device-paths/IPC-channels against source reality. Catches both attacks in delta analysis.
4. **secpol Policy Lint** — flags policies where `*_init` types have implicit access to entropy devices. Catches the structural condition Attack #2 exploits.

See [`tests/README.md`](tests/README.md) for instructions on verifying each gate fires when the corresponding attack pattern is introduced.

---

## Overview

This repository accompanies a research walkthrough of two distinct attack classes targeting QNX resource managers in environments where mandatory access control (`secpol`) is correctly authored, deployed, and audited per ISO/SAE 21434 §10.

Both attacks originate from a "trusted" Tier-1 supplier binary. Both pass code signing, SBOM scanning, and runtime `secpol` audits. Both deploy through a textbook 21434-compliant integration pipeline.

**Only one is catchable with conventional tooling.**

The other operates in a structural blind spot of the policy lifecycle itself — and its consequences propagate fleet-wide as a silent cryptographic collapse.

---

## ⚠️ Responsible Disclosure & Intent

This research is published for **defensive purposes only**: to help OEMs, Tier-1s, and integrators recognize, detect, and mitigate a class of supply-chain attack that current tooling does not catch.

The code in this repository is intentionally minimal — it demonstrates the *mechanism*, not a weaponized exploit. It is intended for use in:

- Internal red-team exercises against your own QNX integration pipelines
- TARA workshop training material
- CI/CD gate development (test the gate against the attack)
- Academic and industry conference content

**Do not run this against any system you do not own.** Do not deploy modified versions to production vehicles. Do not use this material to undermine functional safety or cybersecurity certification of any product.

---

## Attack #1 — The Trojan Resource Manager *(detectable)*

A QNX resmgr is registered via `secpol_resmgr_attach()` with a clean SBOM and valid code signature. A hidden CLI argument — invisible to manifest review — activates a dormant code path that turns the resmgr into a persistent IPC backdoor.

Every interaction with the resmgr's device node (`cat /dev/attack`, `MsgSend()`, `_IO_CONNECT`) becomes a remote procedure call into attacker-controlled code running with the resmgr's process privileges.

📄 **Full writeup:** [`docs/attack1_trojan_resmgr.md`](docs/attack1_trojan_resmgr.md)
🛠️ **Reference code:** [`src/attack1_trojan_resmgr/`](src/attack1_trojan_resmgr/)
🛡️ **Catchable with:** argument-surface contracts, CI fuzzing, per-supplier `secpol` allow-lists.

---

## Attack #2 — Pre-Transition Entropy Poisoning *(taxonomy-defeating)*

***This is the one that breaks the model.***

Same supplier, different binary. **No CLI arguments. No undocumented APIs. No suspicious syscalls in isolation.** The integrator generates a least-privilege policy via `secpolgenerate`, defines a tight transition lattice (`resmgr_init` → `run_safe`), and audits it. Textbook ISO 21434 §10. Zero protection against this attack.

The malicious binary doesn't violate the policy. It exploits the **structural privilege window the policy mandates** — opening `/dev/random` for write during `resmgr_init`, poisoning the entropy pool with constants (`0x00`, `0x44`...), then calling `secpol_transition_type()` to drop into `run_safe`.

Post-transition, the binary is indistinguishable from a benign supplier resmgr. **The crime is committed in the past tense; the process transitions into compliance.**

`secpol` enforces **spatial isolation** — what's permitted *now*. It has **no temporal model** of pre-transition behavior. The transition is not a sandbox boundary; it is a renaming ceremony. The same architectural pattern as setuid dropping privileges *after* the damage is done.

📄 **Full writeup:** [`docs/attack2_entropy_poisoning.md`](docs/attack2_entropy_poisoning.md)
🛠️ **Reference code:** [`src/attack2_entropy_poisoning/`](src/attack2_entropy_poisoning/)
🛡️ **Mitigation guide:** [`docs/mitigations.md`](docs/mitigations.md)

---

## Fleet-Scale Blast Radius

In a UN R155 / ISO 21434 program, a poisoned entropy pool propagates fleet-wide:

- 🔑 **Secure boot** — predictable HSM challenge nonces = forgeable boot
- 🔑 **TLS 1.3 / ISO 15118-2 Plug & Charge** — predictable ECDHE = full MITM + contract certificate forgery
- 🔑 **SecOC freshness values** — replayable, defeating the AUTOSAR SecOC threat model
- 🔑 **HSM session keys** — predictable = keystore extraction
- 🔑 **End-of-line provisioning** — every vehicle off the line shares the weakness → fleet-scale key collision

**One poisoned resmgr at one Tier-1 = every key in every vehicle on that platform pre-computed at the factory.**

This is the same failure class as the Debian OpenSSL CVE-2008-0166 incident and the Heninger et al. "Mining Your Ps and Qs" findings — applied at the operating-system layer of a safety-critical embedded platform.

---

## Repository Structure

```
.
├── README.md                          # This file
├── SECURITY.md                        # Responsible disclosure
├── LICENSE                            # MIT — see file
├── docs/
│   ├── attack1_trojan_resmgr.md       # Attack #1 full writeup
│   ├── attack2_entropy_poisoning.md   # Attack #2 full writeup
│   ├── mitigations.md                 # SDLC + runtime mitigations
│   └── threat_model.md                # TARA-aligned threat model
├── src/
│   ├── attack1_trojan_resmgr/         # Reference resmgr (Attack #1)
│   └── attack2_entropy_poisoning/     # Reference resmgr (Attack #2)
├── policy/
│   ├── secpol_baseline.txt            # Integrator's "correct" policy
│   └── secpol_hardened.txt            # Proposed fix with staged init types
├── build/                             # Momentics IDE / qcc build configs
└── assets/                            # Diagrams, screenshots
```

---

## Build & Run (QNX 8.0)

Tested on QNX 8.0 with Momentics IDE 8.0.3 on a VMware x86_64 VM.

```sh
# Compile both reference resmgrs
qcc -Vgcc_ntox86_64 -o bin.attack src/attack1_trojan_resmgr/main.c -lsecpol
qcc -Vgcc_ntox86_64 -o bin.transition_rm src/attack2_entropy_poisoning/main.c -lsecpol

# Compile + push the policy
secpolcompile policy/secpol_baseline.txt -o secpol.bin
secpolpush secpol.bin

# Demonstrate Attack #1
./bin.attack /dev/attack &
cat /dev/attack       # → "hello" (proof of code execution post-attach)

# Demonstrate Attack #2
./bin.transition_rm &
cat /dev/random | hd  # → "4444 4444 4444 4444 ..." (poisoned pool)
```

See [`docs/lab_setup.md`](docs/lab_setup.md) for VM provisioning, secpol toolchain setup, and Momentics project import.

---

## Citing This Work

If you reference this research in academic, industry, or training material, please cite:

> El Bahaey, M. (2026). *QNX Resource Manager Attacks With `secpol` Enabled: Pre-Transition Entropy Poisoning as a Supply-Chain Attack Class.* GitHub repository. https://github.com/moustafa991982/QNX-Resource-manager-attacks-with-Secpol-enabled
>
> Companion video: https://www.youtube.com/watch?v=UI1BrkiCBUo

---

## Related Reading

- ISO/SAE 21434:2021 — *Road vehicles — Cybersecurity engineering*
- UN Regulation No. 155 — *Cyber security and cyber security management system*
- NIST SP 800-90B — *Recommendation for the Entropy Sources Used for Random Bit Generation*
- Heninger, N. et al. (2012) — *Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices*
- Debian Security Advisory DSA-1571 / CVE-2008-0166 — *OpenSSL predictable random number generator*
- QNX OS Security Guide — *Security policies (`secpol`), abilities, and resource managers*

---

## Author

**Moustafa El Bahaey**
Chief Systems Engineer · Automotive Cybersecurity & Embedded Systems
ISO/SAE 21434 · PMP · QNX · HSM · PKI

🔗 LinkedIn · 📺 [YouTube — Autonomous Instruments](https://www.youtube.com/channel/UCONfgZ0rkujC4TgBGVkX-wA)

---

## License

MIT — see [`LICENSE`](LICENSE). Research published for defensive use only.
