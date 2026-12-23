#!/usr/bin/env bash
# Advisory cross-check of Milkybar verdicts against Tamarin via
# examples/crosscheck/manifest-tamarin.tsv (attack README §7.3, WS15 M15.10).
# Tamarin covers what ProVerif cannot express: interleaved sessions and
# time-indexed corruption. Each source is scanned through the legacy frontend,
# whose verdicts fill the table, and again with --unified. Any goal or verdict
# that the two do not share fails the check.
#
# CROSSCHECK_CI=1 requires live verdicts from both tools and fails on a
# faithful-row Milkybar-HOLDS-vs-Tamarin-VIOLATED contradiction, on a Milkybar
# HOLDS against a ground-truth VIOLATED, or on any Tamarin tool error. A Tamarin
# timeout or an incomplete analysis is UNKNOWN, not a failure.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

ci_mode=0
if [ "${CROSSCHECK_CI:-0}" = "1" ]; then
    ci_mode=1
fi

manifest=examples/crosscheck/manifest-tamarin.tsv
results_doc=examples/crosscheck/results-tamarin.md
if [ ! -f "$manifest" ]; then
    echo "error: $manifest is missing" >&2
    exit 2
fi

tam_bin=${TAMARIN_BIN:-}
if [ -z "$tam_bin" ]; then
    tam_bin=$(command -v tamarin-prover || true)
fi
if [ -z "$tam_bin" ] || [ ! -x "$tam_bin" ]; then
    echo "error: Tamarin not found; set TAMARIN_BIN=/path/to/tamarin-prover" >&2
    exit 2
fi

mb_bin=${MILKYBAR_BIN:-target/release/milkybar}
if [ ! -x "$mb_bin" ]; then
    echo "error: no Milkybar binary at $mb_bin; build it or set MILKYBAR_BIN" >&2
    exit 2
fi

# Per-model wall clock. Tamarin needs Maude and can be slow; an expiry is an
# UNKNOWN row, never a verdict.
per_model_timeout=${TAMARIN_TIMEOUT:-900}
timeout_bin=$(command -v timeout || command -v gtimeout || true)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/tam" "$tmp/mb"

safe_name() {
    printf '%s' "$1" | tr '/' '_'
}

rows() {
    awk -F'\t' '!/^[[:space:]]*#/ && NF' "$manifest"
}

# --- Tamarin ---------------------------------------------------------------
rows | awk -F'\t' '{print $3}' | LC_ALL=C sort -u > "$tmp/models"
tool_errors=0
while IFS= read -r model; do
    [ -n "$model" ] || continue
    name=$(safe_name "$model")
    out="$tmp/tam/$name.out"
    : > "$tmp/tam/$name.res"
    if [ ! -f "$model" ]; then
        echo "error: $model is missing" >&2
        exit 2
    fi
    set +e
    if [ -n "$timeout_bin" ]; then
        "$timeout_bin" "$per_model_timeout" "$tam_bin" --prove "$model" > "$out" 2>&1
    else
        "$tam_bin" --prove "$model" > "$out" 2>&1
    fi
    rc=$?
    set -e
    if [ "$rc" -eq 124 ]; then
        echo "note: Tamarin timed out after ${per_model_timeout}s on $model; its lemmas are UNKNOWN" >&2
        continue
    fi
    # A missing summary means Tamarin did not analyse the model at all (a parse
    # error, a wellformedness refusal, a crash): that is a tool error, loud.
    if ! grep -q '^summary of summaries:' "$out"; then
        echo "error: Tamarin produced no summary for $model (exit $rc)" >&2
        sed -n '1,20p' "$out" >&2 || true
        tool_errors=$((tool_errors + 1))
        continue
    fi
    awk '
        /^summary of summaries:/ { insummary = 1; next }
        insummary && match($0, /^[[:space:]]+[A-Za-z_][A-Za-z_0-9]*[[:space:]]*\(/) {
            name = $1
            if ($0 ~ /: verified/) verdict = "HOLDS"
            else if ($0 ~ /: falsified/) verdict = "VIOLATED"
            else verdict = "UNKNOWN"
            print name "|" verdict
        }
    ' "$out" > "$tmp/tam/$name.res"
done < "$tmp/models"

# --- Milkybar --------------------------------------------------------------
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

rows | awk -F'\t' '{print $1}' | LC_ALL=C sort -u > "$tmp/sources"
: > "$tmp/frontends.txt"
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
frontends_differ=$(wc -l < "$tmp/frontends.txt" | tr -d ' ')

# --- Rows ------------------------------------------------------------------
: > "$tmp/rows.tsv"
: > "$tmp/p0.txt"
: > "$tmp/warnings.txt"
missing=0
faithful_total=0
faithful_agree=0
faithful_disagree=0
p0_count=0
p0_confirmed=0
contradictions=0

while IFS=$'\t' read -r src goal spthy lemma class gt mb_stored note; do
    case "$src" in ''|\#*) continue ;; esac

    tam_verdict=UNKNOWN
    if [ "$class" = "gap" ]; then
        tam_verdict="N/A"
    else
        res="$tmp/tam/$(safe_name "$spthy").res"
        live=$(awk -F'|' -v l="$lemma" '$1 == l { print $2; exit }' "$res" 2>/dev/null || true)
        if [ -n "$live" ]; then
            tam_verdict="$live"
        elif [ -s "$res" ]; then
            echo "error: $spthy has no lemma named '$lemma'" >&2
            missing=$((missing + 1))
            tam_verdict="MISSING"
        fi
    fi

    mb_verdict="$mb_stored"
    mbres="$tmp/mb/$(safe_name "$src").res"
    live=$(awk -F'|' -v g="$goal" '$1 == g { print $2; exit }' "$mbres" 2>/dev/null || true)
    if [ -n "$live" ]; then
        mb_verdict="$live"
    else
        echo "error: no live Milkybar verdict for goal '$goal' in $src" >&2
        missing=$((missing + 1))
        mb_verdict="MISSING"
    fi

    if [ "$class" = "faithful" ] && [ "$tam_verdict" != "UNKNOWN" ] && [ "$tam_verdict" != "MISSING" ]; then
        faithful_total=$((faithful_total + 1))
        if [ "$tam_verdict" = "$gt" ]; then
            faithful_agree=$((faithful_agree + 1))
            tam_status="Tamarin=GT"
        else
            faithful_disagree=$((faithful_disagree + 1))
            tam_status="TAMARIN-DISAGREE ($tam_verdict vs GT $gt)"
        fi
    elif [ "$class" = "gap" ]; then
        tam_status="Tamarin N/A (gap)"
    else
        tam_status="Tamarin $tam_verdict ($class)"
    fi

    if [ "$mb_verdict" = "$gt" ]; then
        mb_status="Milkybar=GT"
    elif [ "$mb_verdict" = "HOLDS" ] && [ "$gt" = "VIOLATED" ]; then
        mb_status="Milkybar HOLDS vs GT VIOLATED (P0 false-HOLDS)"
    else
        mb_status="Milkybar≠GT ($mb_verdict vs $gt)"
    fi
    status="$mb_status; $tam_status"

    if [ "$mb_verdict" = "HOLDS" ] && [ "$gt" = "VIOLATED" ]; then
        p0_count=$((p0_count + 1))
        if [ "$tam_verdict" = "VIOLATED" ]; then
            p0_confirmed=$((p0_confirmed + 1))
            printf 'P0 false-HOLDS: %s | %s (Tamarin %s VIOLATED confirms)\n' \
                "$src" "$goal" "$class" >> "$tmp/p0.txt"
        else
            printf 'P0 false-HOLDS: %s | %s (not confirmed by Tamarin: %s)\n' \
                "$src" "$goal" "$tam_verdict" >> "$tmp/p0.txt"
        fi
    fi

    if [ "$mb_verdict" = "HOLDS" ] && [ "$tam_verdict" = "VIOLATED" ]; then
        if [ "$class" = "faithful" ]; then
            contradictions=$((contradictions + 1))
            printf 'CONTRADICTION (faithful): %s | %s: Milkybar HOLDS, Tamarin VIOLATED\n' \
                "$src" "$goal" >> "$tmp/p0.txt"
        else
            printf 'warning (%s model): %s | %s: Milkybar HOLDS, Tamarin VIOLATED — read the trace before calling it a bug\n' \
                "$class" "$src" "$goal" >> "$tmp/warnings.txt"
        fi
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$src" "$goal" "$mb_verdict" "$tam_verdict" "$gt" "$class" "$status" "$note" >> "$tmp/rows.tsv"
done < "$manifest"

table="$tmp/table.md"
{
    echo "| Source | Goal | Milkybar | Tamarin | Ground truth | Model | Status |"
    echo "|---|---|---|---|---|---|---|"
    awk -F'\t' '{ printf "| `%s` | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7 }' "$tmp/rows.tsv"
} > "$table"

# An optional drift gate: results-tamarin.md carries no recorded table until a
# run has produced one (M15.10 landed with no Tamarin available locally), and an
# absent baseline cannot hide a contradiction, so it is not a failure.
table_changed=0
have_baseline=0
if [ "$ci_mode" -eq 1 ] && [ -f "$results_doc" ]; then
    expected_table="$tmp/expected-table.md"
    awk '
        /^## Full results table/ { section = 1; next }
        section && /^\| Source \| Goal \|/ { intable = 1 }
        intable { if (/^\|/) print; else exit }
    ' "$results_doc" > "$expected_table"
    if [ -s "$expected_table" ]; then
        have_baseline=1
        if ! diff -u "$expected_table" "$table" > "$tmp/table.diff"; then
            table_changed=1
        fi
    fi
fi

echo "## Milkybar vs Tamarin cross-check (advisory)"
echo
echo "Milkybar binary: $mb_bin (live run)"
echo "Tamarin binary: $tam_bin"
"$tam_bin" --version 2>&1 | head -1 || true
if [ "$ci_mode" -eq 1 ]; then
    echo "Mode: CI (strict; live verdicts required from both tools)"
fi
echo
if [ -s "$tmp/p0.txt" ]; then
    echo "### P0"
    cat "$tmp/p0.txt"
    echo
fi
if [ -s "$tmp/warnings.txt" ]; then
    echo "### Warnings (stronger-adversary models)"
    cat "$tmp/warnings.txt"
    echo
fi
if [ "$frontends_differ" -gt 0 ]; then
    echo "### Legacy and unified verdicts differ"
    cat "$tmp/frontends.txt"
    echo
fi
cat "$table"
echo
if [ "$ci_mode" -eq 1 ] && [ "$table_changed" -eq 1 ]; then
    echo "### Table differs from committed $results_doc"
    echo
    cat "$tmp/table.diff"
    echo
fi

echo "Summary:"
echo "  P0 false-HOLDS vs ground truth: $p0_count ($p0_confirmed confirmed by a Tamarin VIOLATED)"
echo "  Faithful-row Milkybar HOLDS vs Tamarin VIOLATED: $contradictions"
echo "  Tamarin faithful rows: $faithful_agree/$faithful_total agree with ground truth; $faithful_disagree disagree"
unknown_rows=$(awk -F'\t' '$4 == "UNKNOWN" { n++ } END { print n+0 }' "$tmp/rows.tsv")
echo "  Tamarin UNKNOWN rows (timeout or incomplete analysis): $unknown_rows"
echo "  Legacy and unified frontends: $frontends_differ differing line(s) over $(wc -l < "$tmp/sources" | tr -d ' ') sources"
if [ "$tool_errors" -gt 0 ]; then
    echo "  Tamarin models it could not analyse: $tool_errors"
fi
if [ "$missing" -gt 0 ]; then
    echo "  Missing verdicts (lemma or goal not found): $missing"
fi
if [ "$ci_mode" -eq 1 ]; then
    if [ "$have_baseline" -eq 1 ]; then
        if [ "$table_changed" -eq 1 ]; then
            echo "  Table vs $results_doc: CHANGED (unexpected)"
        else
            echo "  Table vs $results_doc: MATCH"
        fi
    else
        echo "  Table vs $results_doc: no recorded baseline yet; this run's table is the one to record"
    fi
    if [ "$tool_errors" -gt 0 ] || [ "$missing" -gt 0 ]; then
        echo "  Result: FAIL"
        exit 2
    fi
    if [ "$contradictions" -gt 0 ] || [ "$p0_count" -gt 0 ] || [ "$table_changed" -eq 1 ] || [ "$frontends_differ" -gt 0 ]; then
        echo "  Result: FAIL"
        exit 1
    fi
    echo "  Result: PASS"
    exit 0
fi
if [ "$tool_errors" -gt 0 ] || [ "$missing" -gt 0 ]; then
    exit 2
fi
if [ "$p0_count" -gt 0 ] || [ "$contradictions" -gt 0 ] || [ "$faithful_disagree" -gt 0 ] || [ "$frontends_differ" -gt 0 ]; then
    exit 1
fi
exit 0
