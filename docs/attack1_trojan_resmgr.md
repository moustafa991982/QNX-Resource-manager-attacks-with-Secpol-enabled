# Attack #1 — The Trojan Resource Manager

> **Class:** Detectable supply-chain attack via undocumented argument surface and privileged IPC backdoor.
> **Target:** QNX-based ECUs with multi-supplier integration and `secpol`-enforced policy.
> **Catchable with:** argument-surface contracts, CI fuzzing, per-supplier `secpol` allow-lists.

📺 **Video walkthrough:** https://www.youtube.com/watch?v=UI1BrkiCBUo

---

## The Supplier Story

A Tier-1 ships a QNX resource manager as part of a zonal controller package:

- ✅ Binary signed with the supplier's release key
- ✅ Clean SPDX-2.3 SBOM, zero open CVEs
- ✅ Passes the integrator's full battery of integration tests
- ✅ Static analysis (Coverity, Klocwork) returns no findings

The integrator wires it into the build. At boot, `secpol_resmgr_attach()` registers `/dev/attack` in the POSIX namespace. The ECU boots normally and reports green.

Nothing looks wrong. Nothing *is* wrong, by every conventional measure.

---

## The Attack Chain

### 1. Hidden CLI argument parsed by `main()`

The supplier's documentation declares one mandatory argument (the device path). The binary actually parses a second, optional argument that activates a dormant code path. No spec mentions it. No header file declares it. No test case exercises it.

**The argument exists only in the compiled binary, where source-level review never reaches.**

### 2. No bounds, no allow-list — argument injection

Once the hidden argument is recognized, the resmgr accepts arbitrary string content. No length check. No character allow-list. The string is passed directly into the resmgr's internal dispatch logic, which interprets it as a directive.

The resmgr isn't running shellcode. **It's running its own legitimate code paths in configurations the supplier never documented.**

### 3. Resmgr becomes a persistent IPC backdoor

A QNX resource manager is not a driver. **It is a privileged process that brokers the POSIX namespace itself.** Every `open()`, `read()`, `write()`, `devctl()`, and `MsgSend()` against its registered path resolves through the resmgr's dispatch loop. Every callback (`io_read`, `io_write`, `io_devctl`) executes with the resmgr's process privileges, **not the caller's**.

Every interaction with `/dev/attack` is, mechanically, an RPC into attacker-controlled code at the privilege level of the resmgr itself.

### 4. Trigger payload

```sh
# cat /dev/attack
hello
```

In production, that payload pivots laterally:

- `MsgSendv()` to other resmgrs in the IPC graph
- Sniffing `devctl()` traffic flowing through neighboring resmgrs
- Hijacking `_IO_CONNECT` messages from legitimate clients (QNX namespace squatting)

POSIX semantics provide no cryptographic identity for `/dev` nodes. Clients have no way to authenticate the path they opened.

---

## Why It Matters

A resmgr is **not a driver — it's a privileged API gateway**.

In a zonal automotive architecture, resmgrs broker access to:
- CAN, LIN, FlexRay buses
- SecOC-protected message channels
- HSM communication endpoints
- DoIP diagnostics
- The Ethernet stack

A single trojan resmgr — properly placed — can MITM the entire vehicle bus while presenting itself as a benign device node to every diagnostic tool, integration test, and runtime audit.

**The blast radius is bounded by what the resmgr can reach through the IPC graph — which, in practice, is the entire process tree of the ECU.**

---

## Detection & Mitigation

| Control | What it catches |
|---|---|
| **Argument-surface contracts** | Supplier declares every CLI argument; CI verifies the binary parses no others |
| **CI-stage fuzzing** of `main()` and exported entry points | Reveals dormant argument paths |
| **Manifest-vs-binary differential analysis** | Fails the build when behavioral surface diverges from spec |
| **Per-supplier `secpol` allow-lists** | Constrains *which* paths a given supplier may attach |
| **Symbol table & string analysis** of release artifacts | Surfaces suspicious string constants ("hello" trigger, hidden flags) |

This attack class is **catchable with disciplined engineering practice**. The tooling exists. The methodology is well-understood. The cost is engineering discipline at scale across thirty-plus Tier-1 deliverables.

**Painful. Solvable.**

For the attack class that *isn't* solvable with conventional tooling, see [Attack #2 — Pre-Transition Entropy Poisoning](attack2_entropy_poisoning.md).
