#!/usr/bin/env bash
# Advisory cross-check of Milkybar verdicts against ProVerif via examples/crosscheck/manifest.tsv.
# Each source is scanned through the legacy frontend, whose verdicts fill the table, and again with
# --unified. Any goal or verdict that the two do not share fails the check.
# CROSSCHECK_CI=1 requires live verdicts and fails on drift from the table in results.md or a new
# faithful-row HOLDS-vs-ProVerif-VIOLATED contradiction.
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
    awk '
        /^Verification summary:/ { insummary = 1; next }
        insummary && /^Query / {
            if ($0 ~ / is true\.$/) print "HOLDS"
            else if ($0 ~ / is false\.$/) print "VIOLATED"
            else print "UNKNOWN"
        }
    ' "$out" > "$tmp/pv/$(safe_name "$pv").res"
done < "$tmp/pvs"

# scan_source SOURCE RESULT [--unified]
scan_source() {
    local src=$1 res=$2 option=${3:-} rc
    set +e
    "$mb_bin" scan "$src" ${option:+"$option"} > "$res.out" 2>&1
    rc=$?
    set -e
    if [ "$rc" -eq 1 ] || [ "$rc" -gt 3 ]; then
        echo "error: milkybar scan ${option:+$option }exited $rc on $src" >&2
        head -5 "$res.out" >&2 || true
        exit 2
    fi
    sed -n -E 's/^[[:space:]]*line [0-9]+: (.*)[[:space:]][[:space:]](HOLDS|VIOLATED|UNKNOWN|UNSUPPORTED|VACUOUS)[[:space:]]*$/\1|\2/p' \
        "$res.out" > "$res"
}

awk -F'\t' '!/^[[:space:]]*#/ && NF {print $1}' "$manifest" | LC_ALL=C sort -u > "$tmp/sources"
: > "$tmp/frontends.txt"
if [ "$have_mb" -eq 1 ]; then
    while IFS= read -r src; do
        [ -n "$src" ] || continue
        res="$tmp/mb/$(safe_name "$src").res"
        scan_source "$src" "$res"
        scan_source "$src" "$res.unified" --unified
        if ! diff "$res" "$res.unified" > "$tmp/frontends.diff"; then
            sed -n -e "s|^< |$src: only legacy: |p" -e "s|^> |$src: only unified: |p" \
                "$tmp/frontends.diff" >> "$tmp/frontends.txt"
        fi
    done < "$tmp/sources"
fi
frontends_differ=$(wc -l < "$tmp/frontends.txt" | tr -d ' ')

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

while IFS=$'\t' read -r src goal pv qidx model gt mb_stored note; do
    case "$src" in ''|\#*) continue ;; esac
    pvres="$tmp/pv/$(safe_name "$pv").res"
    pv_verdict="N/A"
    weak=""
    if [ "$qidx" != "-" ]; then
        raw=$(sed -n "${qidx}p" "$pvres" 2>/dev/null || true)
        case "$raw" in
            HOLDS | VIOLATED) pv_verdict=$raw ;;
            *) pv_verdict=UNKNOWN ;;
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
    elif [ "$mb_verdict" = "HOLDS" ] && [ "$gt" = "VIOLATED" ]; then
        mb_status="Milkybar HOLDS vs GT VIOLATED (P0 false-HOLDS)"
    else
        mb_status="Milkybar≠GT ($mb_verdict vs $gt)"
    fi
    status="$mb_status; $pv_status"

    if [ "$mb_verdict" = "HOLDS" ] && [ "$gt" = "VIOLATED" ]; then
        p0_count=$((p0_count + 1))
        if [ "$model" != "gap" ] && [ "$pv_verdict" = "VIOLATED" ]; then
            p0_confirmed=$((p0_confirmed + 1))
            p0_note="ProVerif=$model VIOLATED confirms"
        else
            p0_note="not confirmed by a faithful ProVerif model"
        fi
        printf 'P0 false-HOLDS: %s | %s (Milkybar HOLDS vs ground truth VIOLATED; %s)\n' \
            "$src" "$goal" "$p0_note" >> "$p0_file"
        if [ "$model" != "gap" ] && [ "$pv_verdict" = "VIOLATED" ]; then
            status="$status; P0 confirmed"
        fi
    fi
    if [ "$model" != "gap" ] && [ "$mb_verdict" = "HOLDS" ] && [ "$pv_verdict" = "VIOLATED" ]; then
        holds_vs_pv_attack_total=$((holds_vs_pv_attack_total + 1))
        printf "| \`%s\` | %s | %s | %s | %s | %s | %s |\n" \
            "$src" "$goal" "$mb_verdict" "$pv_show" "$gt" "$model" "$status" >> "$tmp/contradictions.md"
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$src" "$goal" "$mb_verdict" "$pv_show" "$gt" "$model" "$status" "$note" >> "$tmp/rows.tsv"
done < "$manifest"

table="$tmp/table.md"
{
    echo "| Source | Goal | Milkybar | ProVerif | Ground truth | Model | Status |"
    echo "|---|---|---|---|---|---|---|"
    awk -F'\t' '{
        printf "| `%s` | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7
    }' "$tmp/rows.tsv"
} > "$table"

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
    echo "### P0 false-HOLDS (Milkybar HOLDS, ground truth VIOLATED)"
    cat "$p0_file"
    echo
fi
if [ "$frontends_differ" -gt 0 ]; then
    echo "### FAIL: legacy and unified verdicts differ"
    cat "$tmp/frontends.txt"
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
if [ "$have_mb" -eq 1 ]; then
    echo "  Legacy and unified frontends: $frontends_differ differing line(s) over $(wc -l < "$tmp/sources" | tr -d ' ') sources"
fi
if [ "$ci_mode" -eq 1 ]; then
    echo "  Milkybar HOLDS vs ProVerif VIOLATED on faithful/proxy rows: $holds_vs_pv_attack_total (known in committed baseline: $known_contradictions; new: $new_contradictions)"
    if [ "$table_changed" -eq 1 ]; then
        echo "  Table vs $results_doc: CHANGED (unexpected)"
    else
        echo "  Table vs $results_doc: MATCH"
    fi
    if [ "$ci_missing" -gt 0 ]; then
        echo "  Live Milkybar verdicts missing: $ci_missing (manifest-snapshot fallback disabled)"
    fi
    if [ "$ci_missing" -gt 0 ] || [ "$new_contradictions" -gt 0 ] || [ "$table_changed" -eq 1 ] || [ "$frontends_differ" -gt 0 ]; then
        echo "  Result: FAIL"
        if [ "$ci_missing" -gt 0 ]; then
            exit 2
        fi
        exit 1
    fi
    echo "  Result: PASS"
    exit 0
fi
if [ "$p0_count" -gt 0 ] || [ "$pv_faithful_disagree" -gt 0 ] || [ "$frontends_differ" -gt 0 ]; then
    exit 1
fi
exit 0
