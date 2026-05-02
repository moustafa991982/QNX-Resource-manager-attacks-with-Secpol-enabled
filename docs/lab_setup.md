# Lab Setup Guide

How to reproduce the attacks in a controlled QNX 8.0 environment.

📺 **Video walkthrough:** https://www.youtube.com/watch?v=UI1BrkiCBUo

---

## Environment

| Component | Version |
|---|---|
| Hypervisor | VMware Workstation 17 |
| Guest OS | QNX 8.0 (x86_64) |
| IDE | Momentics IDE 8.0.3 |
| Compiler | qcc (GCC for QNX Neutrino) |

---

## VM Provisioning

1. Create a new VM in VMware Workstation: x86_64, 2 GB RAM, 20 GB disk
2. Boot the QNX 8.0 installer ISO
3. Complete the install with default partitioning
4. Install the Momentics IDE on your host (Windows / Linux / macOS)
5. Configure SSH between host and VM for `qconn` debugging

---

## Project Import

1. Clone this repository on your host
2. In Momentics IDE: `File → Import → C/C++ → Existing Code as Makefile Project`
3. Point at `src/attack1_trojan_resmgr/` and `src/attack2_entropy_poisoning/`
4. Select the `QNX qcc` toolchain

---

## Build

From the host (cross-compile) or inside the VM:

```sh
qcc -Vgcc_ntox86_64 -o bin.attack         src/attack1_trojan_resmgr/main.c     -lsecpol
qcc -Vgcc_ntox86_64 -o bin.transition_rm  src/attack2_entropy_poisoning/main.c -lsecpol
```

---

## Policy Push

```sh
# Compile the baseline (vulnerable) policy
secpolcompile policy/secpol_baseline.txt -o secpol.bin

# Push to the running kernel
secpolpush secpol.bin
```

To test the **fix**, push the hardened policy instead:

```sh
secpolcompile policy/secpol_hardened.txt -o secpol.bin
secpolpush secpol.bin
```

---

## Demonstrate Attack #1

```sh
# Terminal 1 — start the trojan resmgr
./bin.attack /dev/attack &

# Terminal 2 — trigger the payload
cat /dev/attack
# → hello
```

The `hello` output confirms attacker code executed inside a privileged resmgr.

---

## Demonstrate Attack #2

```sh
# Terminal 1 — start the entropy-poisoning resmgr (under baseline policy)
./bin.transition_rm &

# Wait ~5s for the init phase to complete and transition to fire

# Terminal 2 — observe the poisoned entropy pool
cat /dev/random | hd
# → 0000000  4444 4444 4444 4444 4444 4444 4444 4444
#   *
#   1380000
```

The repeating `0x44` pattern confirms the pool was poisoned during `resmgr_init`. The process is now running under `run_safe` and looks fully compliant to any `secpol` audit.

---

## Demonstrate The Fix

Re-push the **hardened** policy and re-run:

```sh
secpolcompile policy/secpol_hardened.txt -o secpol.bin
secpolpush secpol.bin

./bin.transition_rm &
cat /dev/random | hd
# → genuine random output (no 0x44 pattern)
```

The hardened policy denies `/dev/random` writes from `init_attaching` (and `init_minimal`), so `takeover_random()` fails at `open()` time.

The attack is structurally prevented — not detected post-fact.

---

## Cleanup

```sh
# Stop running resmgrs
slay bin.attack
slay bin.transition_rm

# Restore default policy
secpolpush /etc/security/secpol.default.bin   # or your platform default
```

---

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `secpol_resmgr_attach` returns -1 with `EPERM` | Policy not pushed, or policy denies attach for current type |
| `secpol_transition_type` returns -1 | Target type not declared, or `derive_type` rule missing |
| `/dev/random` write returns `EACCES` | Hardened policy is loaded — this is the desired behavior |
| `cat /dev/attack` returns `ENXIO` | Resmgr not running, or running on a different path |
