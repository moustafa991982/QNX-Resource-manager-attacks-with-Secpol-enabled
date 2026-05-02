#!/usr/bin/env bash
# =============================================================================
# secpol_lint.sh
# -----------------------------------------------------------------------------
# Validates secpol policy files for structural correctness and flags any
# policy that grants entropy-device access during an init-phase type.
#
# Heuristics:
#   - Every `type X;` declaration must have a matching `allow X self:ability`
#   - `allow_attach` rules must reference declared types
#   - WARN if any *_init type is granted access to /dev/random
#     (this is the structural condition Attack #2 exploits)
# =============================================================================

set -uo pipefail

POLICY_DIR="${1:-policy/}"

if [[ ! -d "$POLICY_DIR" ]]; then
    echo "⚠ Policy dir $POLICY_DIR not found. Skipping."
    exit 0
fi

echo "🔍 Linting secpol policies in $POLICY_DIR"
echo ""

ERRORS=0
WARNINGS=0

for policy in "$POLICY_DIR"*.txt "$POLICY_DIR"*.spol; do
    [[ -f "$policy" ]] || continue

    echo "📄 $policy"

    # Extract declared types
    DECLARED_TYPES=$(grep -E '^type\s+[A-Za-z_][A-Za-z0-9_]*\s*;' "$policy" \
                     | sed -E 's/^type\s+([A-Za-z_][A-Za-z0-9_]*)\s*;.*/\1/' || true)

    if [[ -z "$DECLARED_TYPES" ]]; then
        echo "   ⚠ No type declarations found"
        WARNINGS=$((WARNINGS+1))
    else
        echo "   Declared types: $(echo "$DECLARED_TYPES" | tr '\n' ' ')"
    fi

    # Check each declared SUBJECT type has an ability rule.
    # Resource types (those used in `<type>:file`, `<type>:dir` etc) don't
    # need self:ability rules — they describe targets, not subjects.
    for t in $DECLARED_TYPES; do
        # Heuristic: if the type appears as `<t>:file` or similar, it's a resource type.
        if grep -qE "\\b${t}:(file|dir|sock_file|chr_file|blk_file|fifo_file)\\b" "$policy"; then
            continue   # resource type — skip ability check
        fi
        if ! grep -qE "^allow\\s+${t}\\s+self:ability" "$policy"; then
            echo "   ❌ Subject type '$t' declared but has no allow ... self:ability rule"
            ERRORS=$((ERRORS+1))
        fi
    done

    # Flag init-phase types granted /dev/random access
    INIT_TYPES=$(echo "$DECLARED_TYPES" | grep -E '_init|init_' || true)
    for t in $INIT_TYPES; do
        # Check explicit allow on random_dev or implicit (no deny + no isolation)
        if grep -qE "^allow\s+${t}\s+random_dev:file.*write" "$policy"; then
            echo "   ❌ STRUCTURAL FLAW: Type '$t' (init-phase) granted WRITE on random_dev"
            echo "       This is the Attack #2 vector. See docs/attack2_entropy_poisoning.md"
            ERRORS=$((ERRORS+1))
        fi

        # Heuristic: if there's no random_dev type AT ALL and the policy uses
        # broad allow_attach for this init type, warn.
        if ! grep -qE "type\s+random_dev" "$policy"; then
            if grep -qE "^allow_attach\s+${t}\s+/\.\.\." "$policy"; then
                echo "   ⚠ Type '$t' has broad allow_attach /... AND no random_dev isolation"
                echo "       /dev/random writes are implicitly permitted during this init phase"
                echo "       (Attack #2 exploits this). See policy/secpol_hardened.txt for the fix."
                WARNINGS=$((WARNINGS+1))
            fi
        fi
    done

    echo ""
done

echo "─────────────────────────────────────────────"
echo "Errors:   $ERRORS"
echo "Warnings: $WARNINGS"

# Errors fail the build; warnings do not (they're advisory).
# The baseline policy is INTENTIONALLY vulnerable as a teaching example,
# so warnings on it are expected and acceptable.
if [[ $ERRORS -gt 0 ]]; then
    echo ""
    echo "❌ secpol Policy Lint: FAIL"
    exit 1
fi

echo "✅ secpol Policy Lint: PASS (warnings are advisory)"
exit 0
