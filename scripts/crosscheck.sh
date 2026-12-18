#!/usr/bin/env bash
# Advisory differential cross-check: Milkybar verdicts vs ProVerif 2.05.
#
# Reads examples/crosscheck/manifest.tsv, runs ProVerif on every translation
# (examples/crosscheck/**/*.pv), parses the per-query true/false results, runs
# `milkybar attack` on each source protocol when the binary exists, and prints
# one row per Milkybar goal with:
#   source | goal | Milkybar | ProVerif | ground truth | model | status
#
# Model column values (see examples/crosscheck/manifest.tsv header):
#   faithful            - faithful Dolev-Yao / algebraic-group encoding for the goal
#   faithful-destructor - field-identity destructors added (documented guards)
#   proxy               - acceptance-authentication proxy for soundness, NOT
#                         knowledge-extraction soundness
#   gap                 - not faithfully expressible in ProVerif; any ProVerif
#                         query result shown is weak-model only and is not used
#                         as a verdict
#
# Modes:
#   default          local run. Milkybar uses the live binary when present,
#                    falling back to the manifest snapshot otherwise. Exit 0 if
#                    no P0 false-HOLDS and no faithful/proxy ProVerif-vs-ground-
#                    truth disagreement; 1 otherwise; 2 on setup/runtime error.
#   CROSSCHECK_CI=1  strict CI mode used by the advisory workflow. Requires a
#                    live Milkybar binary and a live verdict line for every
#                    manifest goal (a missing binary or unmatched goal line is
#                    fatal; no manifest-snapshot fallback). Compares the
#                    generated table with the committed full results table in
#                    examples/crosscheck/results.md and fails loudly on any
#                    unexpected table change or on any new non-gap row where
#                    Milkybar HOLDS contradicts a ProVerif ATTACK. Known
#                    baseline contradictions recorded in the committed table
#                    are reported but do not fail the job. Exit 0 only when the
#                    table matches and no new contradiction appears; 1 on
#                    cross-check failure; 2 on setup/runtime/fallback error.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

ci_mode=0
if [ "${CROSSCHECK_CI:-0}" = "1" ]; then
    ci_mode=1
fi
results_doc=examples/crosscheck/results.md

if [ "$ci_mode" -eq 1 ] && [ ! -f "$results_doc" ]; then
    echo "error: CI mode requires $results_doc as the committed baseline" >&2
    exit 2
fi

manifest=examples/crosscheck/manifest.tsv
if [ ! -f "$manifest" ]; then
    echo "error: $manifest is missing" >&2
    exit 2
fi

pv_bin=${PROVERIF_BIN:-}
if [ -z "$pv_bin" ]; then
    pv_bin=$(command -v proverif || true)
fi
if [ -z "$pv_bin" ] || [ ! -x "$pv_bin" ]; then
    echo "error: ProVerif not found; set PROVERIF_BIN=/path/to/proverif" >&2
    exit 2
fi

mb_bin=${MILKYBAR_BIN:-target/release/milkybar}
have_mb=0
if [ -x "$mb_bin" ]; then
    have_mb=1
fi
if [ "$ci_mode" -eq 1 ] && [ "$have_mb" -ne 1 ]; then
    echo "error: CI mode requires a live Milkybar binary at $mb_bin; refusing manifest-snapshot fallback" >&2
    exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/pv" "$tmp/mb"

safe_name() {
    printf '%s' "$1" | tr '/' '_'
}

# ---- Run ProVerif on every unique translation file. ----
awk -F'\t' '!/^[[:space:]]*#/ && NF {print $3}' "$manifest" | LC_ALL=C sort -u > "$tmp/pvs"
while IFS= read -r pv; do
    [ -n "$pv" ] || continue
    out="$tmp/pv/$(safe_name "$pv").out"
    set +e
    "$pv_bin" "$pv" > "$out" 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] || grep -q '^Error:' "$out"; then
        echo "error: ProVerif failed on $pv (exit $rc)" >&2
        head -5 "$out" >&2 || true
        exit 2
    fi
    # Extract the Verification summary query results in order.
    awk '
        /^Verification summary:/ { insummary = 1; next }
        insummary && /^Query / {
            if ($0 ~ / is true\.$/) print "HOLDS"
            else if ($0 ~ / is false\.$/) print "ATTACK"
            else print "UNKNOWN"
        }
    ' "$out" > "$tmp/pv/$(safe_name "$pv").res"
done < "$tmp/pvs"

# ---- Optionally run Milkybar on every unique source .mb file. ----
awk -F'\t' '!/^[[:space:]]*#/ && NF {print $1}' "$manifest" | LC_ALL=C sort -u > "$tmp/sources"
if [ "$have_mb" -eq 1 ]; then
    while IFS= read -r src; do
        [ -n "$src" ] || continue
        out="$tmp/mb/$(safe_name "$src").out"
        set +e
        "$mb_bin" attack "$src" > "$out" 2>&1
        rc=$?
        set -e
        if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
            echo "error: milkybar attack exited $rc on $src" >&2
            head -5 "$out" >&2 || true
            exit 2
        fi
        sed -n -E 's/^[[:space:]]*line [0-9]+: (.*)[[:space:]][[:space:]](HOLDS|ATTACK|UNKNOWN|UNSUPPORTED|VACUOUS)[[:space:]]*$/\1|\2/p' \
            "$out" > "$tmp/mb/$(safe_name "$src").res"
    done < "$tmp/sources"
fi

# ---- Join manifest rows with ProVerif and Milkybar results. ----
: > "$tmp/rows.tsv"
: > "$tmp/contradictions.md"
ci_missing=0
holds_vs_pv_attack_total=0
p0_count=0
p0_confirmed=0
pv_faithful_total=0
pv_faithful_agree=0
pv_faithful_disagree=0
p0_file="$tmp/p0.txt"
: > "$p0_file"

# Use a tab-reading loop over the manifest; rows are small and bounded.
while IFS=$'\t' read -r src goal pv qidx model gt mb_stored note; do
    case "$src" in ''|\#*) continue ;; esac
    pvres="$tmp/pv/$(safe_name "$pv").res"
    pv_verdict="N/A"
    weak=""
    if [ "$qidx" != "-" ]; then
        raw=$(sed -n "${qidx}p" "$pvres" 2>/dev/null || true)
        case "$raw" in
            HOLDS) pv_verdict=HOLDS ;;
            ATTACK) pv_verdict=ATTACK ;;
            ''|*) pv_verdict=UNKNOWN ;;
        esac
    fi

    mb_verdict="$mb_stored"
    if [ "$have_mb" -eq 1 ]; then
        mbres="$tmp/mb/$(safe_name "$src").res"
        if [ -f "$mbres" ]; then
            live=$(awk -F'|' -v g="$goal" '$1 == g { print $2; exit }' "$mbres")
            if [ -n "$live" ]; then
                mb_verdict="$live"
            elif [ "$ci_mode" -eq 1 ]; then
                echo "error: CI mode: no live Milkybar verdict line for goal '$goal' in $src (refusing manifest snapshot fallback)" >&2
                ci_missing=$((ci_missing + 1))
                mb_verdict="MISSING"
            fi
        elif [ "$ci_mode" -eq 1 ]; then
            echo "error: CI mode: no Milkybar result file for $src (refusing manifest snapshot fallback)" >&2
            ci_missing=$((ci_missing + 1))
            mb_verdict="MISSING"
        fi
    fi

    status=""
    if [ "$model" = "gap" ]; then
        if [ "$pv_verdict" != "N/A" ]; then
            weak=" (weak-model $pv_verdict only)"
        fi
        pv_show="N/A (gap)$weak"
        pv_status="ProVerif N/A (gap)"
    else
        pv_show="$pv_verdict"
        pv_faithful_total=$((pv_faithful_total + 1))
        if [ "$pv_verdict" = "$gt" ]; then
            pv_faithful_agree=$((pv_faithful_agree + 1))
            pv_status="ProVerif=GT"
        elif [ "$model" = "proxy" ]; then
            pv_faithful_disagree=$((pv_faithful_disagree + 1))
            pv_status="PROXY-DISAGREE (proxy $pv_verdict vs GT $gt)"
        else
            pv_faithful_disagree=$((pv_faithful_disagree + 1))
            pv_status="PROVERIF-DISAGREE ($pv_verdict vs GT $gt)"
        fi
    fi
    if [ "$mb_verdict" = "$gt" ]; then
        mb_status="Milkybar=GT"
    elif [ "$mb_verdict" = "HOLDS" ] && [ "$gt" = "ATTACK" ]; then
        mb_status="Milkybar HOLDS vs GT ATTACK (P0 false-HOLDS)"
    else
        mb_status="Milkybar≠GT ($mb_verdict vs $gt)"
    fi
    status="$mb_status; $pv_status"

    if [ "$mb_verdict" = "HOLDS" ] && [ "$gt" = "ATTACK" ]; then
        p0_count=$((p0_count + 1))
        if [ "$model" != "gap" ] && [ "$pv_verdict" = "ATTACK" ]; then
            p0_confirmed=$((p0_confirmed + 1))
            p0_note="ProVerif=$model ATTACK confirms"
        else
            p0_note="not confirmed by a faithful ProVerif model"
        fi
        printf 'P0 false-HOLDS: %s | %s (Milkybar HOLDS vs ground truth ATTACK; %s)\n' \
            "$src" "$goal" "$p0_note" >> "$p0_file"
        if [ "$model" != "gap" ] && [ "$pv_verdict" = "ATTACK" ]; then
            status="$status; P0 confirmed"
        fi
    fi
    if [ "$model" != "gap" ] && [ "$mb_verdict" = "HOLDS" ] && [ "$pv_verdict" = "ATTACK" ]; then
        holds_vs_pv_attack_total=$((holds_vs_pv_attack_total + 1))
        printf "| \`%s\` | %s | %s | %s | %s | %s | %s |\n" \
            "$src" "$goal" "$mb_verdict" "$pv_show" "$gt" "$model" "$status" >> "$tmp/contradictions.md"
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$src" "$goal" "$mb_verdict" "$pv_show" "$gt" "$model" "$status" "$note" >> "$tmp/rows.tsv"
done < "$manifest"

# ---- Render the full results table. ----
table="$tmp/table.md"
{
    echo "| Source | Goal | Milkybar | ProVerif | Ground truth | Model | Status |"
    echo "|---|---|---|---|---|---|---|"
    awk -F'\t' '{
        printf "| `%s` | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7
    }' "$tmp/rows.tsv"
} > "$table"

# ---- CI mode: compare against the committed results table. ----
table_changed=0
known_contradictions=0
new_contradictions=0
if [ "$ci_mode" -eq 1 ]; then
    expected_table="$tmp/expected-table.md"
    awk '
        /^## Full results table/ { section = 1; next }
        section && /^\| Source \| Goal \|/ { intable = 1 }
        intable {
            if (/^\|/) print
            else exit
        }
    ' "$results_doc" > "$expected_table"
    if [ ! -s "$expected_table" ]; then
        echo "error: CI mode: could not extract the full results table from $results_doc" >&2
        exit 2
    fi
    if ! diff -u "$expected_table" "$table" > "$tmp/table.diff"; then
        table_changed=1
    fi
    while IFS= read -r row; do
        [ -n "$row" ] || continue
        if grep -Fqx -- "$row" "$expected_table"; then
            known_contradictions=$((known_contradictions + 1))
        else
            new_contradictions=$((new_contradictions + 1))
        fi
    done < "$tmp/contradictions.md"
fi

# ---- Report ----
echo "## Milkybar vs ProVerif cross-check (advisory)"
echo
if [ "$have_mb" -eq 1 ]; then
    echo "Milkybar binary: $mb_bin (live run)"
else
    echo "Milkybar binary: $mb_bin missing; Milkybar column uses manifest snapshot"
fi
echo "ProVerif binary: $pv_bin"
if [ "$ci_mode" -eq 1 ]; then
    echo "Mode: CI (strict; no manifest-snapshot fallback)"
fi
echo
if [ "$p0_count" -gt 0 ]; then
    echo "### P0 false-HOLDS (Milkybar HOLDS, ground truth ATTACK)"
    cat "$p0_file"
    echo
fi
cat "$table"
echo
if [ "$ci_mode" -eq 1 ] && [ "$table_changed" -eq 1 ]; then
    echo "### FAIL: table differs from committed $results_doc"
    echo
    cat "$tmp/table.diff"
    echo
fi

echo
echo "Summary:"
echo "  P0 false-HOLDS vs ground truth: $p0_count ($p0_confirmed independently confirmed by a faithful/proxy ProVerif query)"
echo "  ProVerif faithful/proxy rows: $pv_faithful_agree/$pv_faithful_total agree with ground truth; $pv_faithful_disagree disagree"
gap_rows=$(awk -F'\t' '$6 == "gap" { n++ } END { print n+0 }' "$tmp/rows.tsv")
echo "  Modelling-gap rows: $gap_rows (not counted as ProVerif verdicts)"
if [ "$ci_mode" -eq 1 ]; then
    echo "  Milkybar HOLDS vs ProVerif ATTACK on faithful/proxy rows: $holds_vs_pv_attack_total (known in committed baseline: $known_contradictions; new: $new_contradictions)"
    if [ "$table_changed" -eq 1 ]; then
        echo "  Table vs $results_doc: CHANGED (unexpected)"
    else
        echo "  Table vs $results_doc: MATCH"
    fi
    if [ "$ci_missing" -gt 0 ]; then
        echo "  Live Milkybar verdicts missing: $ci_missing (manifest-snapshot fallback disabled)"
    fi
    if [ "$ci_missing" -gt 0 ] || [ "$new_contradictions" -gt 0 ] || [ "$table_changed" -eq 1 ]; then
        echo "  Result: FAIL"
        if [ "$ci_missing" -gt 0 ]; then
            exit 2
        fi
        exit 1
    fi
    echo "  Result: PASS"
    exit 0
fi
if [ "$p0_count" -gt 0 ] || [ "$pv_faithful_disagree" -gt 0 ]; then
    exit 1
fi
exit 0
