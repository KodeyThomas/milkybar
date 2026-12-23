#!/usr/bin/env bash
# The engine differential (attack README §7.2 and M15.11; symvm README §7). Runs `milkybar scan`
# twice on every protocol of examples/ but those of crosscheck, lang and unified: a reference
# engine and a candidate, then classifies each goal.
#
# All of it runs through the legacy frontend and again with --unified, with a report for each. A
# goal, a verdict of either engine or a class that the two frontends do not share is
# FRONTENDS-DIFFER.
#
# Until the VM engine lands (WS18 M8-M11, which adds its column here), the one candidate is the
# AST engine with the schedule flipped: `interleave;` added to a sequential multi-session threat
# block, or removed from an interleaved one. The interleaved attacker includes the sequential one
# (every sequential run is one interleaving), so on one goal:
#   CONFLICT      sequential VIOLATED but interleaved HOLDS: one of the two is false (a P0);
#   INT-VIOLATED  a VIOLATED only the interleaved schedule finds;
#   INT-WEAKER    sequential decided, interleaved UNKNOWN (an interleaved agreement HOLDS is UNKNOWN);
#   INT-STRONGER  sequential undecided, interleaved decided;
#   DIFFER        any other change (VACUOUS, UNSUPPORTED);
#   same          otherwise.
# Single-session and passive-network protocols, where interleaving changes nothing, run the
# reference only for this column.
#
# The VM column (WS18 M11) runs when the binary has `scan --engine` (MILKYBAR_VM_ENGINE=0
# turns it off): every protocol again with `--engine vm`, the attack engine over the symbolic
# VM's entry summaries, at the same seed, against the AST reference:
#   VM-CONFLICT   one engine VIOLATED, the other HOLDS or VACUOUS: one of the two is false (a P0);
#   VM-WEAKER     AST decided, VM UNKNOWN or UNSUPPORTED (a summary gap, or a rule the VM
#                 source does not conclude);
#   VM-STRONGER   AST undecided, VM decided;
#   VM-DIFFER     any other change;
#   same          otherwise.
# A VM VIOLATED must be confirmed by its VM replay as the reference's are. Every VIOLATED must be confirmed by its VM replay. Each goal is labelled with the
# theories its protocol uses and its written schedule; the summary has one row per theory and per
# schedule, and a census of the reference verdicts by theory.
#
# Exits 1 on a CONFLICT, a VM-CONFLICT or a FRONTENDS-DIFFER, a VIOLATED the VM does not reproduce
# (scan exit 4), an engine error, a goal only one engine reports or a flip that did not change the
# model line. Without --soundness-only, a VIOLATED without a VM confirmation fails too (printed as
# ADVISORY with it).
# --time prints per-file wall clock by set (attack README §8.1) and every run over the §8.2
# budgets: 30 s per file at the default threat settings, 20 s with `interleave`; with the VM
# column, also the VM engine's total against the AST reference's, beside the symvm README §7
# gate of 1.5x (reported, not enforced until the default flips).
# The seed is fixed (MILKYBAR_SEED overrides it), so verdicts are reproducible; MILKYBAR_ENGINE_SETS
# names a subset of the example sets, each a directory of examples/ or `top` for the files beside
# them. Files run in parallel, MILKYBAR_ENGINE_JOBS at a time (one per CPU by default); set it to 1
# for wall clocks without contention.
set -euo pipefail
export LC_ALL=C

soundness_only=0
time_mode=0
for arg in "$@"; do
    case $arg in
    --soundness-only) soundness_only=1 ;;
    --time) time_mode=1 ;;
    *) echo "usage: $0 [--soundness-only] [--time]" >&2; exit 2 ;;
    esac
done

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
seed=${MILKYBAR_SEED:-0x$(printf '11%.0s' $(seq 32))}
all_sets() {
    local dir
    echo top
    for dir in examples/*/; do
        dir=$(basename "$dir")
        case $dir in
        crosscheck | lang | unified) ;;
        *) echo "$dir" ;;
        esac
    done
}
sets=${MILKYBAR_ENGINE_SETS:-$(all_sets)}

if [ ! -x "$bin" ]; then
    echo "error: $bin is missing; run 'cargo build --release' first" >&2
    exit 2
fi

jobs=${MILKYBAR_ENGINE_JOBS:-$(getconf _NPROCESSORS_ONLN)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

vm_engine=0
if [ "${MILKYBAR_VM_ENGINE:-1}" != 0 ] && "$bin" scan --help 2>&1 | grep -q -- '--engine'; then
    vm_engine=1
fi

now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }

# The theories a protocol uses, from its declarations: `group` always, `hash` for a hash call,
# and one per WS20 primitive kind (attack README §2.6-§2.7).
theories() {
    perl -ne '
        next if m{^\s*//};
        $t{hash} = 1 if /\bhash(_scalar)?\s*\(/;
        $t{$1} = 1 if /^\s*(mac|kdf|aead|sig|kem)\s+[A-Za-z_]\w*\s*=/;
        $t{psk} = 1 if /^\s*psk\s+[A-Za-z_]/;
        END { print join("+", "group", grep { $t{$_} } qw(hash mac kdf aead psk sig kem)), "\n" }
    ' "$1"
}

# The text of example $1 that the legacy frontend reads, which has no function outside a protocol.
legacy_form() {
    local old=crates/milkybar-cli/tests/conversion/${1#examples/}
    if [ -f "$old" ] && grep -q '^fn ' "$1"; then
        echo "$old"
    else
        echo "$1"
    fi
}

# Runs `scan` on $3 (reported as $2, in set $1) through the frontend of $option with any further
# arguments, writing its output to $4 and "rc seconds" to $4.rc, and its time to $times_file.
run_attack() {
    local start rc
    start=$(now)
    set +e
    "$bin" scan "$3" ${option:+"$option"} --seed "$seed" "${@:5}" >"$4" 2>&1
    rc=$?
    set -e
    echo "$rc $(perl -e "printf '%.3f', $(now) - $start")" >"$4.rc"
    printf '%s|%s|%s|%s\n' "$1" "$(cut -d' ' -f2 "$4.rc")" "$(grep -q '^  model: sessions interleave' "$4" && echo int || echo seq)" "$2" >>"$times_file"
}

# "line N: goal|VERDICT" for every goal, and the VIOLATED/confirmation counts.
verdicts() {
    sed -n -E 's/^ +(line [0-9]+: .*)  (HOLDS|VIOLATED|UNKNOWN|UNSUPPORTED|VACUOUS)$/\1|\2/p' "$1"
}
check_vm() {
    local attacks confirmed
    attacks=$(grep -cE '^ +line [0-9]+: .*  VIOLATED$' "$2" || true)
    confirmed=$(grep -c '^      vm: confirmed on ' "$2" || true)
    if [ "$attacks" -ne "$confirmed" ]; then
        echo "UNCONFIRMED $1: $confirmed of $attacks VIOLATED goal(s) confirmed on the VM" >>"$tmp/report"
    fi
}
engine_ok() {
    local rc
    rc=$(cut -d' ' -f1 "$2.rc")
    case $rc in
    0 | 2 | 3) return 0 ;;
    4) echo "VM-NOT-REPRODUCED $1: a VIOLATED does not reproduce on the VM" >>"$tmp/report" ;;
    *) echo "ERROR $1: scan exited $rc" >>"$tmp/report" ;;
    esac
    return 1
}

# Classifies file $3 of set $2 through frontend $4, writing its rows, times and reports to the
# directory $1.
check_file() {
    set -euo pipefail
    local tmp=$1 set=$2 file=$3 option='' source
    local times_file=$tmp/times ref=$tmp/ref.out vm=$tmp/vm.out cand=$tmp/cand.out
    local th sched sessions cand_src want goal v
    if [ "$4" = unified ]; then
        option=--unified
        source=$file
    else
        source=$(legacy_form "$file")
    fi
    mkdir "$tmp"
    : >"$tmp/report"
    th=$(theories "$source")
    run_attack "$set" "$file" "$source" "$ref"
    if [ "$(cut -d' ' -f1 "$ref.rc")" -eq 1 ] && ! grep -qE '^ +line [0-9]+: ' "$ref"; then
        echo "SKIP $file: scan exits 1 ($(grep -m1 'error' "$ref" || echo 'no goals'))" >>"$tmp/skips"
        return
    fi
    engine_ok "$file" "$ref" || return 0
    check_vm "$file" "$ref"
    sched=$(grep -q '^  model: sessions interleave' "$ref" && echo int || echo seq)
    sessions=$(sed -n -E 's/^  threat: sessions ([0-9]+).*/\1/p' "$ref")
    verdicts "$ref" >"$tmp/ref.v"
    if [ "$vm_engine" -eq 1 ]; then
        times_file=$tmp/vmtimes
        run_attack "$set" "$file (vm engine)" "$source" "$vm" --engine vm
        times_file=$tmp/times
        if engine_ok "$file (vm engine)" "$vm"; then
            check_vm "$file (vm engine)" "$vm"
            verdicts "$vm" | awk -F'|' -v f="$file" -v th="$th" -v set="$set" '
                NR == FNR { a[$1] = $2; next }
                {
                    if (!($1 in a)) { printf "%s|%s|%s|%s|-|%s|missing\n", f, $1, th, set, $2; next }
                    x = a[$1]; y = $2; delete a[$1]
                    proved_x = x == "HOLDS" || x == "VACUOUS"; proved_y = y == "HOLDS" || y == "VACUOUS"
                    open_x = x == "UNKNOWN" || x == "UNSUPPORTED"; open_y = y == "UNKNOWN" || y == "UNSUPPORTED"
                    if (x == y) k = "same"
                    else if ((x == "VIOLATED" && proved_y) || (y == "VIOLATED" && proved_x)) k = "VM-CONFLICT"
                    else if (open_y && !open_x) k = "VM-WEAKER"
                    else if (open_x && !open_y) k = "VM-STRONGER"
                    else k = "VM-DIFFER"
                    printf "%s|%s|%s|%s|%s|%s|%s\n", f, $1, th, set, x, y, k
                }
                END { for (g in a) printf "%s|%s|%s|%s|%s|-|missing\n", f, g, th, set, a[g] }
            ' "$tmp/ref.v" - >>"$tmp/vmrows"
        fi
    fi
    if [ "${sessions:-1}" -le 1 ] || grep -qE '^  threat: .*network passive' "$ref"; then
        while IFS='|' read -r goal v; do
            printf '%s|%s|%s|%s|%s|-|single\n' "$file" "$goal" "$th" "$sched" "$v"
        done <"$tmp/ref.v" >>"$tmp/rows"
        return
    fi

    # The candidate: the same protocol with the schedule flipped, on the same lines.
    cand_src=$tmp/$(basename "$file")
    if [ "$sched" = int ]; then
        perl -pe 's/\binterleave\s*;\s*// unless m{^\s*//}' "$source" >"$cand_src"
        want='never interleaved'
    else
        perl -pe '$d ||= s/^([^\/]*?)\bthreat\s*\{/${1}threat { interleave;/' "$source" >"$cand_src"
        want='sessions interleave'
    fi
    run_attack "$set" "$file (schedule flipped)" "$cand_src" "$cand"
    engine_ok "$file (schedule flipped)" "$cand" || return 0
    if ! grep -q "^  model: .*$want" "$cand"; then
        echo "ERROR $file: flipping the schedule did not change the model line" >>"$tmp/report"
        return
    fi
    check_vm "$file (schedule flipped)" "$cand"
    verdicts "$cand" >"$tmp/cand.v"
    awk -F'|' -v f="$file" -v th="$th" -v s="$sched" '
        NR == FNR { c[$1] = $2; next }
        {
            if (!($1 in c)) { printf "%s|%s|%s|%s|%s|-|missing\n", f, $1, th, s, $2; next }
            seq = s == "seq" ? $2 : c[$1]; int_ = s == "seq" ? c[$1] : $2
            if (seq == int_) k = "same"
            else if (seq == "VIOLATED" && int_ == "HOLDS") k = "CONFLICT"
            else if (int_ == "VIOLATED") k = "INT-VIOLATED"
            else if (int_ == "UNKNOWN" && (seq == "HOLDS" || seq == "VIOLATED")) k = "INT-WEAKER"
            else if (seq == "UNKNOWN" && int_ == "HOLDS") k = "INT-STRONGER"
            else k = "DIFFER"
            printf "%s|%s|%s|%s|%s|%s|%s\n", f, $1, th, s, $2, c[$1], k
            delete c[$1]
        }
        END { for (g in c) printf "%s|%s|%s|%s|-|%s|missing\n", f, g, th, s, c[g] }
    ' "$tmp/cand.v" "$tmp/ref.v" >>"$tmp/rows"
}

export bin seed vm_engine
export -f now theories legacy_form run_attack verdicts check_vm engine_ok check_file
mkdir "$work/legacy" "$work/unified"
n=0
for set in $sets; do
    dir=examples/$set
    if [ "$set" = top ]; then
        dir=examples
    fi
    for file in "$dir"/*.mb; do
        n=$((n + 1))
        for frontend in legacy unified; do
            printf '%s\0%s\0%s\0%s\0' "$work/$frontend/$(printf '%04d' "$n")" "$set" "$file" "$frontend"
        done
    done
done | xargs -0 -n 4 -P "$jobs" "$BASH" -c 'check_file "$@"' check_file

# Prints the report of frontend $1 and adds its totals to $goals, $conflicts, $hard and $unconfirmed.
report_frontend() {
    local tmp=$work/all-$1 part vm_conflicts
    echo "== $1 frontend =="
    mkdir "$tmp"
    for part in rows report times vmrows vmtimes skips; do
        find "$work/$1" -mindepth 2 -name "$part" | sort | xargs cat >"$tmp/$part"
    done

    # The goal rows that are not `same` or single-engine, then the reasons any file was skipped.
    awk -F'|' '$7 != "same" && $7 != "single" {
        printf "%s %s \"%s\" [%s, %s]: reference %s, schedule flipped %s\n", ($7 == "missing" ? "ERROR" : $7), $1, $2, $3, $4, $5, $6
    }' "$tmp/rows"
    cat "$tmp/skips"
    if [ "$soundness_only" -eq 1 ]; then
        sed 's/^UNCONFIRMED /ADVISORY UNCONFIRMED /' "$tmp/report"
    else
        cat "$tmp/report"
    fi

    echo
    echo "differential, AST engine against itself with the schedule flipped (goals per class):"
    awk -F'|' '$7 != "single" {
        n = split($3, t, "+")
        for (i = 1; i <= n; i++) { row["theory " t[i]]; c["theory " t[i], $7]++ }
        row["schedule " $4]; c["schedule " $4, $7]++
    }
    END {
        split("same INT-VIOLATED INT-WEAKER INT-STRONGER DIFFER CONFLICT missing", k, " ")
        printf "  %-18s", ""; for (j = 1; j <= 7; j++) printf " %12s", k[j]; print ""
        for (r in row) {
            line = sprintf("  %-18s", r)
            for (j = 1; j <= 7; j++) line = line sprintf(" %12d", c[r, k[j]])
            print line | "sort"
        }
    }' "$tmp/rows"
    echo "reference verdicts by theory (every goal):"
    awk -F'|' '{
        n = split($3, t, "+")
        for (i = 1; i <= n; i++) { row[t[i]]; c[t[i], $5]++ }
    }
    END {
        split("HOLDS VIOLATED UNKNOWN UNSUPPORTED VACUOUS", k, " ")
        printf "  %-18s", ""; for (j = 1; j <= 5; j++) printf " %12s", k[j]; print ""
        for (r in row) {
            line = sprintf("  %-18s", r)
            for (j = 1; j <= 5; j++) line = line sprintf(" %12d", c[r, k[j]])
            print line | "sort"
        }
    }' "$tmp/rows"

    echo
    if [ "$vm_engine" -eq 1 ]; then
        awk -F'|' '$7 != "same" {
            printf "%s %s \"%s\" [%s]: ast %s, vm %s\n", ($7 == "missing" ? "ERROR" : $7), $1, $2, $4, $5, $6
        }' "$tmp/vmrows"
        echo "differential, VM engine against the AST engine (goals per class):"
        awk -F'|' '{ row["set " $4]; c["set " $4, $7]++; row["all"]; c["all", $7]++ }
        END {
            split("same VM-STRONGER VM-WEAKER VM-DIFFER VM-CONFLICT missing", k, " ")
            printf "  %-18s", ""; for (j = 1; j <= 6; j++) printf " %12s", k[j]; print ""
            for (r in row) {
                line = sprintf("  %-18s", r)
                for (j = 1; j <= 6; j++) line = line sprintf(" %12d", c[r, k[j]])
                print line | "sort"
            }
        }' "$tmp/vmrows"
    else
        echo "differential, VM engine against the AST engine: blocked ($bin has no \`scan --engine\`, or MILKYBAR_VM_ENGINE=0)"
    fi

    if [ "$time_mode" -eq 1 ]; then
        echo
        echo "wall clock per scan run, by set (seconds; attack README §8.1):"
        for sched in seq int; do
            awk -F'|' -v s="$sched" '$3 == s { print $1, $2 }' "$tmp/times" | sort -k1,1 -k2,2n | awk -v s="$sched" '
                { n[$1]++; v[$1, n[$1]] = $2; tot[$1] += $2; all[++N] = $2; T += $2 }
                function q(set, cnt, p,   i) { i = int(cnt * p + 0.999999); if (i < 1) i = 1; return v[set, i] }
                END {
                    if (N == 0) exit
                    printf "  %-11s %-12s %6s %9s %8s %8s %8s\n", (s == "seq" ? "sequential" : "interleaved"), "set", "runs", "total", "median", "p90", "max"
                    for (set in n) printf "  %-11s %-12s %6d %9.1f %8.2f %8.2f %8.2f\n", "", set, n[set], tot[set], q(set, n[set], 0.5), q(set, n[set], 0.9), v[set, n[set]] | "sort"
                    close("sort")
                    printf "  %-11s %-12s %6d %9.1f\n", "", "all", N, T
                }'
        done
        if [ "$vm_engine" -eq 1 ]; then
            ast_total=$(awk -F'|' '$4 !~ /schedule flipped/ { t += $2 } END { printf "%.1f", t }' "$tmp/times")
            vm_total=$(awk -F'|' '{ t += $2 } END { printf "%.1f", t }' "$tmp/vmtimes")
            awk -v a="$ast_total" -v v="$vm_total" 'BEGIN {
                printf "  VM engine: %.1f s against the AST reference runs %.1f s: %.2fx (gate 1.5x at the default flip)\n", v, a, (a > 0 ? v / a : 0)
            }'
        fi
        awk -F'|' '($3 == "seq" && $2 > 30) || ($3 == "int" && $2 > 20) {
            printf "OVER-BUDGET %s (%s): %.1f s, over the §8.2 budget of %d s\n", $4, ($3 == "seq" ? "sequential" : "interleaved"), $2, ($3 == "seq" ? 30 : 20)
        }' "$tmp/times"
    fi

    vm_conflicts=$(awk -F'|' '$7 == "CONFLICT" || $7 == "VM-CONFLICT" || $7 == "missing"' "$tmp/rows" "$tmp/vmrows" | wc -l | tr -d ' ')
    conflicts=$((conflicts + vm_conflicts))
    hard=$((hard + $(grep -cE '^(ERROR|VM-NOT-REPRODUCED) ' "$tmp/report" || true)))
    unconfirmed=$((unconfirmed + $(grep -c '^UNCONFIRMED ' "$tmp/report" || true)))
    goals=$((goals + $(wc -l <"$tmp/rows")))
    echo
}

goals=0 conflicts=0 hard=0 unconfirmed=0
report_frontend legacy
report_frontend unified

# Every goal of an example with its verdicts and classes, without its line, which another text of
# the example may change.
without_lines() {
    sed -E 's/^([^|]*\|)line [0-9]+: /\1/' "$1/rows" "$1/vmrows" | sort
}
without_lines "$work/all-legacy" >"$work/legacy.goals"
without_lines "$work/all-unified" >"$work/unified.goals"
differ=0
if ! diff "$work/legacy.goals" "$work/unified.goals" >"$work/frontends"; then
    sed -n -e 's/^< /FRONTENDS-DIFFER only legacy: /p' -e 's/^> /FRONTENDS-DIFFER only unified: /p' "$work/frontends"
    differ=$(grep -c '^[<>] ' "$work/frontends")
fi

echo "engines: $goals goal(s) over both frontends; conflicts: $conflicts, engine errors: $hard, unconfirmed VIOLATED files: $unconfirmed, lines on which the frontends differ: $differ"
if [ "$soundness_only" -eq 1 ]; then
    [ $((conflicts + hard + differ)) -eq 0 ]
else
    [ $((conflicts + hard + unconfirmed + differ)) -eq 0 ]
fi
