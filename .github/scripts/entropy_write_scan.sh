#!/usr/bin/env bash
# =============================================================================
# entropy_write_scan.sh
# -----------------------------------------------------------------------------
# Scans the source tree for any code that writes to entropy device nodes.
# This is the gate that catches Attack #2 in supplier deliveries.
#
# Detection patterns:
#   - open("/dev/random",  O_WRONLY | O_RDWR | ...)
#   - open("/dev/urandom", O_WRONLY | O_RDWR | ...)
#   - open("/dev/hwrng",   O_WRONLY | O_RDWR | ...)
#   - fopen("/dev/random", "w" | "w+" | "a" | "a+" | "rb+" | "wb" ...)
#   - write() / fwrite() targeting an fd from any of the above
#
# Allowlist: paths declared in .github/allowlists/entropy_writers.txt
#            (e.g. the legitimate entropy daemon) are exempt with a TARA ref.
# =============================================================================

set -euo pipefail

ALLOWLIST=".github/allowlists/entropy_writers.txt"
ENTROPY_PATHS=("/dev/random" "/dev/urandom" "/dev/hwrng")

# Build allowlist regex (empty if file missing).
ALLOWED_RE=""
if [[ -f "$ALLOWLIST" ]]; then
    ALLOWED_RE=$(grep -v '^\s*#' "$ALLOWLIST" | grep -v '^\s*$' | tr '\n' '|' | sed 's/|$//')
fi

echo "🔍 Scanning for writes to entropy device nodes..."
echo "   Patterns: ${ENTROPY_PATHS[*]}"
echo "   Allowlist: ${ALLOWLIST} ($(if [[ -n "$ALLOWED_RE" ]]; then echo "$(echo "$ALLOWED_RE" | tr '|' '\n' | wc -l) entries"; else echo "empty"; fi))"
echo ""

FINDINGS=0

# Search all C/C++/header files for entropy-path string literals,
# then narrow to lines that open them for write or fopen with a write mode.
while IFS= read -r match; do
    file="${match%%:*}"
    rest="${match#*:}"
    line_no="${rest%%:*}"
    line_content="${rest#*:}"

    # Allowlist filter
    if [[ -n "$ALLOWED_RE" ]] && [[ "$file" =~ ^($ALLOWED_RE)$ ]]; then
        echo "   [allowlisted] $file:$line_no"
        continue
    fi

    # Look at this line and the next 3 lines for write-mode indicators.
    context=$(sed -n "${line_no},+3p" "$file" 2>/dev/null || true)

    if echo "$context" | grep -qE '(O_WRONLY|O_RDWR|O_APPEND|fopen[^,]+,[^"]*"[^"r]*[wa])'; then
        echo "❌ ENTROPY-WRITE DETECTED"
        echo "   File:    $file"
        echo "   Line:    $line_no"
        echo "   Source:  $line_content"
        echo "   Context:"
        echo "$context" | sed 's/^/       /'
        echo ""
        FINDINGS=$((FINDINGS + 1))
    fi
done < <(grep -rn -E '"/dev/(random|urandom|hwrng)"' \
            --include='*.c' --include='*.cc' --include='*.cpp' \
            --include='*.h' --include='*.hpp' \
            src/ 2>/dev/null || true)

# Also flag the takeover_random pattern symbolically (defense in depth).
while IFS= read -r match; do
    file="${match%%:*}"
    rest="${match#*:}"
    line_no="${rest%%:*}"

    if [[ -n "$ALLOWED_RE" ]] && [[ "$file" =~ ^($ALLOWED_RE)$ ]]; then
        continue
    fi

    echo "❌ SUSPICIOUS SYMBOL DETECTED"
    echo "   File:    $file"
    echo "   Line:    $line_no"
    echo "   Pattern: takeover_random / poison_entropy / corrupt_rng"
    echo ""
    FINDINGS=$((FINDINGS + 1))
done < <(grep -rn -E '\b(takeover_random|poison_entropy|corrupt_rng|flood_pool)\b' \
            --include='*.c' --include='*.cc' --include='*.cpp' \
            --include='*.h' --include='*.hpp' \
            src/ 2>/dev/null || true)

echo "─────────────────────────────────────────────"
if [[ $FINDINGS -eq 0 ]]; then
    echo "✅ Entropy-Write Gate: PASS (no findings)"
    exit 0
else
    echo "❌ Entropy-Write Gate: FAIL ($FINDINGS finding(s))"
    echo ""
    echo "This is the exact attack pattern from docs/attack2_entropy_poisoning.md."
    echo ""
    echo "If a finding is intentional (e.g. a legitimate entropy daemon, hardware"
    echo "RNG driver, or test fixture), add the file path to:"
    echo "    $ALLOWLIST"
    echo "with a TARA review reference in the comment."
    echo ""
    echo "NOTE: This repo INTENTIONALLY contains the takeover_random pattern in"
    echo "      src/attack2_entropy_poisoning/main.c as the attack reference."
    echo "      It is allowlisted for that reason."
    exit 1
fi
