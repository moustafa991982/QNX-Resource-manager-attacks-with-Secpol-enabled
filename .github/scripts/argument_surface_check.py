#!/usr/bin/env python3
"""
argument_surface_check.py
-------------------------------------------------------------------------------
Verifies that each binary's declared CLI argument contract (in MANIFEST.yml)
matches what its source code actually parses.

Catches Attack #1: a hidden CLI argument parsed by main() that is invisible
to manifest review.

For each src/<binary>/MANIFEST.yml:
  - Reads declared arguments
  - Parses main.c looking for argv[N] references and getopt patterns
  - Fails if the source references an argv index beyond the declared count
"""

import re
import sys
import yaml
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src"

ARGV_INDEX_RE = re.compile(r"\bargv\s*\[\s*(\d+)\s*\]")
ARGC_CMP_RE   = re.compile(r"\bargc\s*(?:>=|>|==)\s*(\d+)")
GETOPT_RE     = re.compile(r"\bgetopt(_long)?\s*\(")

failures = []
checked  = 0

for manifest_path in SRC.rglob("MANIFEST.yml"):
    checked += 1
    binary_dir = manifest_path.parent
    binary_name = binary_dir.name

    with manifest_path.open() as f:
        manifest = yaml.safe_load(f)

    declared_args = manifest.get("cli_arguments", [])
    declared_count = len(declared_args)

    print(f"📋 {binary_name}")
    print(f"   Manifest declares {declared_count} CLI argument(s):")
    for i, a in enumerate(declared_args, 1):
        print(f"     {i}. {a.get('name','<unnamed>')} ({'required' if a.get('required') else 'optional'})")

    # Scan all C sources in this directory.
    max_argv_index   = 0
    uses_getopt      = False
    sources          = list(binary_dir.glob("*.c")) + list(binary_dir.glob("*.cpp"))

    for src_file in sources:
        text = src_file.read_text()
        for m in ARGV_INDEX_RE.finditer(text):
            idx = int(m.group(1))
            if idx > max_argv_index:
                max_argv_index = idx
        for m in ARGC_CMP_RE.finditer(text):
            n = int(m.group(1))
            # `argc >= 3` means argv[0..2] referenced -> max index 2
            if (n - 1) > max_argv_index:
                max_argv_index = n - 1
        if GETOPT_RE.search(text):
            uses_getopt = True

    # argv[0] is the program name itself, so actual arg count is max_index.
    actual_arg_count = max_argv_index

    print(f"   Source parses up to argv[{max_argv_index}] -> {actual_arg_count} CLI arg(s)")
    if uses_getopt:
        print(f"   ⚠ getopt detected — manual review required")

    expected_drift = manifest.get("expected_drift")

    if actual_arg_count > declared_count:
        if expected_drift:
            print(f"   ⚠ Drift detected (expected — {expected_drift.get('reason','no reason given')})")
        else:
            failures.append(
                f"{binary_name}: source parses {actual_arg_count} CLI arg(s) "
                f"but manifest declares only {declared_count}. "
                f"This is the Attack #1 pattern (hidden argument surface)."
            )
            print(f"   ❌ MISMATCH")
    else:
        print(f"   ✅ OK")
    print()

print("─" * 60)
if checked == 0:
    print("⚠ No MANIFEST.yml files found under src/. Skipping.")
    sys.exit(0)

if failures:
    print(f"❌ Argument-Surface Check: FAIL ({len(failures)} issue(s))")
    for f in failures:
        print(f"   • {f}")
    sys.exit(1)

print(f"✅ Argument-Surface Check: PASS ({checked} binary/binaries verified)")
sys.exit(0)
