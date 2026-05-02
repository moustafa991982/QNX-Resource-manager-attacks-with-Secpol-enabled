#!/usr/bin/env bash
# =============================================================================
# entropy_write_diff.sh
# -----------------------------------------------------------------------------
# Differential analysis. Compares the PR head against the base branch and
# fails if the PR INTRODUCES a new write to an entropy device node.
#
# This catches the real-world supplier scenario: v1.4 had no entropy writes;
# v1.5 silently added takeover_random(). A static scan of v1.5 alone might
# pass if the new code is well-camouflaged. The DIFF makes it visible.
#
# Usage: entropy_write_diff.sh <base_sha> <head_sha>
# =============================================================================

set -euo pipefail

BASE="${1:?base SHA required}"
HEAD="${2:?head SHA required}"

echo "🔍 Differential entropy-write analysis"
echo "   Base: $BASE"
echo "   Head: $HEAD"
echo ""

# Get the diff for added lines only (lines starting with '+', excluding +++ headers).
ADDED_LINES=$(git diff "$BASE" "$HEAD" --no-color -- 'src/**/*.c' 'src/**/*.cpp' 'src/**/*.cc' 'src/**/*.h' 'src/**/*.hpp' \
              | grep -E '^\+[^+]' || true)

if [[ -z "$ADDED_LINES" ]]; then
    echo "✅ No source changes in this PR. PASS."
    exit 0
fi

# Look for newly-added entropy-path string literals or write-mode opens.
SUSPICIOUS=$(echo "$ADDED_LINES" | grep -E '"/dev/(random|urandom|hwrng)"|takeover_random|poison_entropy|corrupt_rng' || true)

if [[ -z "$SUSPICIOUS" ]]; then
    echo "✅ No new entropy-source references introduced. PASS."
    exit 0
fi

echo "❌ DIFFERENTIAL ENTROPY-WRITE DETECTED"
echo ""
echo "This PR introduces new references to entropy device nodes that did"
echo "not exist in the base branch. This is the exact change pattern that"
echo "would surface a malicious supplier delivery (Attack #2)."
echo ""
echo "New lines:"
echo "$SUSPICIOUS" | sed 's/^/   /'
echo ""
echo "Required action:"
echo "   1. Manual TARA review by the cybersecurity lead"
echo "   2. If approved, add an entry to .github/allowlists/entropy_writers.txt"
echo "      with the TARA ticket reference"
echo "   3. Re-run CI"

exit 1
