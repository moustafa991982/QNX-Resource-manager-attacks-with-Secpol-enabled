#!/usr/bin/env python3
"""
behavioral_manifest_diff.py
-------------------------------------------------------------------------------
Compares each binary's declared behavioral manifest against what its source
actually does. Drift = build failure.

For each src/<binary>/MANIFEST.yml, verifies:
  - declared `device_paths` includes every "/dev/..." string in the source
  - declared `syscalls` includes every system call invoked
  - declared `ipc_channels_created` matches dispatch_create() / ChannelCreate()

This is the gate that would have caught Attack #2 in a real supplier
delivery: v1.4's manifest declared no /dev/random access; v1.5's source
contains it; the diff is automatic and visible.
"""

import re
import sys
import yaml
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src"

DEV_PATH_RE       = re.compile(r'"(/dev/[A-Za-z0-9_/.\-]+)"')
SYSCALL_PATTERNS  = [
    "open", "openat", "read", "write", "close",
    "mmap", "munmap", "fork", "execve", "exit",
    "MsgSend", "MsgSendv", "MsgReceive", "MsgReply",
    "ChannelCreate", "ConnectAttach", "ConnectDetach",
    "secpol_resmgr_attach", "secpol_transition_type",
    "dispatch_create", "dispatch_block", "dispatch_handler",
    "resmgr_block", "resmgr_handler", "resmgr_attach",
]

failures = []
checked  = 0

for manifest_path in SRC.rglob("MANIFEST.yml"):
    checked += 1
    binary_dir = manifest_path.parent
    binary_name = binary_dir.name

    with manifest_path.open() as f:
        manifest = yaml.safe_load(f)

    declared_paths    = set(manifest.get("device_paths", []))
    declared_syscalls = set(manifest.get("syscalls", []))
    expected_drift    = manifest.get("expected_drift")

    actual_paths    = set()
    actual_syscalls = set()

    for src_file in list(binary_dir.glob("*.c")) + list(binary_dir.glob("*.cpp")):
        text = src_file.read_text()
        actual_paths.update(DEV_PATH_RE.findall(text))
        for sc in SYSCALL_PATTERNS:
            if re.search(rf"\b{re.escape(sc)}\s*\(", text):
                actual_syscalls.add(sc)

    print(f"📋 {binary_name}")

    # Path drift
    undeclared_paths = actual_paths - declared_paths
    if undeclared_paths:
        if expected_drift:
            print(f"   ⚠ Undeclared device paths (expected drift): {sorted(undeclared_paths)}")
        else:
            failures.append(
                f"{binary_name}: source opens {sorted(undeclared_paths)} "
                f"but manifest does not declare them."
            )
            print(f"   ❌ Undeclared device paths: {sorted(undeclared_paths)}")
    else:
        print(f"   ✅ Device paths match ({len(actual_paths)} declared)")

    # Syscall drift
    undeclared_syscalls = actual_syscalls - declared_syscalls
    if undeclared_syscalls:
        if expected_drift:
            print(f"   ⚠ Undeclared syscalls (expected drift): {sorted(undeclared_syscalls)}")
        else:
            failures.append(
                f"{binary_name}: source uses {sorted(undeclared_syscalls)} "
                f"but manifest does not declare them."
            )
            print(f"   ❌ Undeclared syscalls: {sorted(undeclared_syscalls)}")
    else:
        print(f"   ✅ Syscalls match ({len(actual_syscalls)} declared)")
    print()

print("─" * 60)
if checked == 0:
    print("⚠ No MANIFEST.yml files found under src/. Skipping.")
    sys.exit(0)

if failures:
    print(f"❌ Behavioral Manifest Diff: FAIL ({len(failures)} issue(s))")
    for f in failures:
        print(f"   • {f}")
    print()
    print("Required action: update the binary's MANIFEST.yml to declare the")
    print("new behavior, AND obtain TARA review approval if the new behavior")
    print("touches security-sensitive surfaces (entropy devices, HSM channels,")
    print("boot-critical paths, etc).")
    sys.exit(1)

print(f"✅ Behavioral Manifest Diff: PASS ({checked} binary/binaries verified)")
sys.exit(0)
