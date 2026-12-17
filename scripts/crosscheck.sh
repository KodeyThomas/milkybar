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
# NOT wired into CI. Exit status: 0 if no P0 false-HOLDS and no faithful/proxy
# ProVerif-vs-ground-truth disagreement; 1 otherwise; 2 on setup/runtime error.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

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

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/pv" "$tmp/mb"

safe_name() {
    printf '%s' "$1" | tr '/' '_'
}

# ---- Run ProVerif on every unique translation file. ----
awk -F'\t' '!/^[[:space:]]*#/ && NF {print $3}' "$manifest" | sort -u > "$tmp/pvs"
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
awk -F'\t' '!/^[[:space:]]*#/ && NF {print $1}' "$manifest" | sort -u > "$tmp/sources"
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
            fi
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

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$src" "$goal" "$mb_verdict" "$pv_show" "$gt" "$model" "$status" "$note" >> "$tmp/rows.tsv"
done < "$manifest"

# ---- Report ----
echo "## Milkybar vs ProVerif cross-check (advisory)"
echo
if [ "$have_mb" -eq 1 ]; then
    echo "Milkybar binary: $mb_bin (live run)"
else
    echo "Milkybar binary: $mb_bin missing; Milkybar column uses manifest snapshot"
fi
echo "ProVerif binary: $pv_bin"
echo
if [ "$p0_count" -gt 0 ]; then
    echo "### P0 false-HOLDS (Milkybar HOLDS, ground truth ATTACK)"
    cat "$p0_file"
    echo
fi
echo "| Source | Goal | Milkybar | ProVerif | Ground truth | Model | Status |"
echo "|---|---|---|---|---|---|---|"
awk -F'\t' '{
    printf "| `%s` | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7
}' "$tmp/rows.tsv"

echo
echo "Summary:"
echo "  P0 false-HOLDS vs ground truth: $p0_count ($p0_confirmed independently confirmed by a faithful/proxy ProVerif query)"
echo "  ProVerif faithful/proxy rows: $pv_faithful_agree/$pv_faithful_total agree with ground truth; $pv_faithful_disagree disagree"
gap_rows=$(awk -F'\t' '$6 == "gap" { n++ } END { print n+0 }' "$tmp/rows.tsv")
echo "  Modelling-gap rows: $gap_rows (not counted as ProVerif verdicts)"
if [ "$p0_count" -gt 0 ] || [ "$pv_faithful_disagree" -gt 0 ]; then
    exit 1
fi
exit 0
