# Verifying the CI Gates

The `.github/workflows/supply-chain-integrity.yml` workflow is **the mitigation,
not just documentation of it**. This file describes how to verify each gate
actually catches what it claims to catch.

📺 **Companion video:** https://www.youtube.com/watch?v=UI1BrkiCBUo

---

## Why this matters

The whole thesis of this repository is that current automotive supply-chain
tooling does not catch Attack #2. A natural skeptic asks: *"prove your gate
would have caught it."*

These tests are that proof.

---

## Test 1 — Entropy Write Gate catches Attack #2

```sh
# Comment out the allowlist entry, then re-run
sed -i 's|^src/attack2_entropy_poisoning|#src/attack2_entropy_poisoning|' \
    .github/allowlists/entropy_writers.txt

.github/scripts/entropy_write_scan.sh
# Expected: ❌ ENTROPY-WRITE DETECTED, exit 1

# Restore
git checkout .github/allowlists/entropy_writers.txt
```

The gate flags `open("/dev/random", O_WRONLY)` in
`src/attack2_entropy_poisoning/main.c` and fails the build with a clear
remediation message pointing at the TARA review process.

## Test 2 — Argument-Surface Check catches Attack #1

```sh
# Remove the expected_drift marker temporarily, then re-run
sed -i '/^expected_drift:/,/^$/d' src/attack1_trojan_resmgr/MANIFEST.yml

python3 .github/scripts/argument_surface_check.py
# Expected: ❌ MISMATCH on attack1, exit 1

# Restore
git checkout src/attack1_trojan_resmgr/MANIFEST.yml
```

The check parses `argv[N]` references in the source, compares against the
declared CLI argument count in `MANIFEST.yml`, and fails when the source
references a higher index than declared.

## Test 3 — Behavioral Manifest Diff catches new device-path opens

```sh
# Remove the expected_drift marker from attack2 manifest
sed -i '/^expected_drift:/,/^$/d' src/attack2_entropy_poisoning/MANIFEST.yml

python3 .github/scripts/behavioral_manifest_diff.py
# Expected: ❌ Undeclared device paths: ['/dev/random'], exit 1

# Restore
git checkout src/attack2_entropy_poisoning/MANIFEST.yml
```

The diff parses every `"/dev/..."` string literal in the source and verifies
each appears in the manifest's `device_paths` list. New device opens that
the supplier did not declare are surfaced for TARA review.

## Test 4 — secpol Policy Lint flags structural weakness

```sh
.github/scripts/secpol_lint.sh policy/
# Expected: ⚠ warning on baseline (intentionally vulnerable),
#           ✅ pass on hardened
```

The linter flags `secpol_baseline.txt` because `resmgr_init` has broad
`allow_attach /...` and no isolated `random_dev` type — the structural
condition Attack #2 requires. The hardened policy passes because it
isolates `random_dev` and restricts entropy writes to a dedicated daemon.

## Test 5 — Differential analysis on a simulated PR

```sh
# Simulate a malicious supplier delivery: v1.4 has no entropy writes,
# v1.5 silently adds takeover_random()
git checkout -b test-malicious-delivery
# (edit a clean source file to add /dev/random write)
git commit -am "v1.5 routine update"

.github/scripts/entropy_write_diff.sh main HEAD
# Expected: ❌ DIFFERENTIAL ENTROPY-WRITE DETECTED, exit 1
```

This is the gate that matters most in practice. Static scans of v1.5 alone
might miss well-camouflaged code, but the **diff against v1.4** makes the
change visible and forces explicit TARA approval.

---

## What "passing" means in this repo

The reference attack code is intentionally allowlisted via:
- `.github/allowlists/entropy_writers.txt` for entropy-write detection
- `expected_drift:` markers in each `MANIFEST.yml` for argument/behavior drift

This lets the workflow stay green on `main` while still demonstrating each
gate's detection logic. Remove an allowlist entry or drift marker to see
the gate fire.

In a real OEM/Tier-1 program, **no `expected_drift` markers would exist** —
any drift would be a build failure requiring TARA review and explicit
allowlist update with a signed approval reference.
