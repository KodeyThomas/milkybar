#!/usr/bin/env bash
# Gating evidence for #185's constant-time claim for the host ADDMOD and MULMOD, and for CSELECT
# (vm-isa-2 rework M4a, R6a) (crates/milkybar-vm/src/u256.rs). Disassembles `U256::addmod`,
# `U256::mulmod` and `U256::cselect` in the release binary, plus every milkybar_vm::u256 function
# they call out of line, and fails on:
#   - a conditional jump not on the allow-list below, or any indirect jump or call;
#   - a `div`/`idiv` instruction or a call to __udivti3, __umodti3, __divti3 or __modti3
#     (hardware and libgcc division take time that depends on the operands);
#   - any other call except memcpy, memset and memmove;
#   - `addmod`, `mulmod` or `cselect` missing, or with no call or tail jump to it (direct, or
#     through the GOT slot holding its address, as Rust calls into another crate): then the
#     interpreter runs an inlined copy this check does not see;
#   - in `cselect` and anything it calls, any conditional jump at all and any `cmov`: a masked
#     select has no public branch to allow.
# Allow-list, the only public branches these functions have: (1) the `n == 0` test, the first
# conditional jump of `addmod`/`mulmod`, a je/jne on flags set by `or` of n's limbs; and
# (2) loop-counter branches, a conditional jump on flags set by `cmp $imm, %reg` where `%reg` is
# stepped by `inc`, `dec`, or `add`/`sub` of an immediate in the same function. Anything else,
# such as `cmp %reg, %reg; jb` from LLVM turning a `lt_mask` select into a branch, is a
# data-dependent branch and fails. x86-64 only (AT&T syntax, GNU or LLVM objdump).
# Usage: scripts/check-ct-asm.sh [path/to/release/milkybar]
set -euo pipefail

bin=${1:-target/release/milkybar}
[[ -x "$bin" ]] || { echo "check-ct-asm: no binary at $bin (cargo build --release -p milkybar-cli)" >&2; exit 2; }
# Entry addresses of addmod and mulmod, and the GOT slots (R_X86_64_RELATIVE) that hold them.
entries=$(nm -C "$bin" | awk '$3 ~ /^<milkybar_vm::u256::U256>::(addmod|mulmod|cselect)$/ { sub(/^0+/, "", $1); print $1 "=" $3 }' | tr '\n' ' ')
slots=$({ objdump -R "$bin" 2>/dev/null || true; } | awk -v e="$entries" '
BEGIN { n = split(e, x, " "); for (i = 1; i <= n; i++) { split(x[i], p, "="); a[p[1]] = p[2] } }
$2 == "R_X86_64_RELATIVE" { v = $3; sub(/^\*ABS\*\+0x0*/, "", v); if (v in a) { r = $1; sub(/^0+/, "", r); print r "=" a[v] } }' | tr '\n' ' ')
objdump -d --no-show-raw-insn -C "$bin" | awk -v sites="$entries $slots" '
BEGIN { k = split(sites, xs, " "); for (i = 1; i <= k; i++) if (split(xs[i], p, "=") == 2) site[p[1]] = p[2] }
function base(m) { sub(/[bwlq]$/, "", m); return m }
function target(ops) {
    sub(/^[^<]*</, "", ops); sub(/>$/, "", ops); sub(/\+0x[0-9a-f]+$/, "", ops); sub(/@plt$/, "", ops)
    return ops
}
/^[0-9a-f]+ <.*>:$/ {
    fn = $0; sub(/^[0-9a-f]+ </, "", fn); sub(/>:$/, "", fn)
    keep = fn ~ /^<?milkybar_vm::u256::/
    next
}
/^ +[0-9a-f]+:[ \t]/ {
    addr = $0; sub(/^ +/, "", addr); sub(/:.*$/, "", addr)
    ins = $0; sub(/^[^\t]*\t/, "", ins); gsub(/\t/, " ", ins); sub(/^ +/, "", ins); sub(/ +#.*$/, "", ins)
    # Drop prefixes: the linker relaxes a GOT call to `addr32 call`.
    while (ins ~ /^(addr32|data16|notrack|bnd|rex\.[A-Z]*|cs|ds) /) sub(/^[^ ]+ +/, "", ins)
    m = ins; sub(/ .*$/, "", m)
    ops = ins; sub(/^[^ ]+ */, "", ops); gsub(/ /, "", ops)
    # A call or tail jump from another function to an entry, direct or through its GOT slot.
    if (m ~ /^(call|jmp)q?$/) {
        x = ops; sub(/^0x/, "", x); sub(/<.*$/, "", x)
        if (ops ~ /^\*/) { x = $0; sub(/^.*# (0x)?/, "", x); sub(/[^0-9a-f].*$/, "", x) }
        if ((x in site) && fn != site[x]) called[site[x]]++
    }
    if (!keep) next
    n[fn]++; A[fn, n[fn]] = addr; M[fn, n[fn]] = m; O[fn, n[fn]] = ops
    if ((m ~ /^(inc|dec)[bwlq]?$/ && ops ~ /^%[a-z0-9]+$/) || \
        (m ~ /^(add|sub)[bwlq]?$/ && ops ~ /^\$0x[0-9a-f]+,%[a-z0-9]+$/)) {
        r = ops; sub(/^.*,/, "", r); step[fn, r] = 1
    }
}
END {
    split("addmod mulmod cselect", roots, " ")
    for (t = 1; t <= 3; t++) {
        root = "<milkybar_vm::u256::U256>::" roots[t]
        if (!(root in n)) { print "FAIL " root " not found in the binary"; bad = 1; continue }
        if (!called[root]) { print "FAIL " root " has no call site: callers run an inlined copy this check does not see"; bad = 1 }
        else print root ": " called[root] " call site(s)"
        todo[++q] = root; seen[root] = 1; strict[root] = roots[t] == "cselect"
    }
    for (h = 1; h <= q; h++) {
        fn = todo[h]; first = 1; setter = ""
        for (i = 1; i <= n[fn]; i++) {
            m = M[fn, i]; ops = O[fn, i]; b = base(m); at = fn " @" A[fn, i] ": " m " " ops
            if (m ~ /^callq?$/) {
                c = target(ops)
                if (ops ~ /^\*/) { print "FAIL indirect call  " at; bad = 1 }
                else if (c ~ /__(u?div|u?mod)ti3$/) { print "FAIL 128-bit division call  " at; bad = 1 }
                else if (c ~ /^<?milkybar_vm::u256::/) {
                    # A callee of a strict function is checked strictly, again if it was not.
                    if (strict[fn] && !strict[c]) { strict[c] = 1; seen[c]++; todo[++q] = c }
                    else if (!seen[c]++) todo[++q] = c
                }
                else if (c !~ /^(memcpy|memset|memmove)$/) { print "FAIL call outside u256  " at; bad = 1 }
            } else if (b ~ /^i?div$/) {
                print "FAIL division instruction  " at; bad = 1
            } else if (m ~ /^jmp/) {
                if (ops ~ /^\*/) { print "FAIL indirect jump  " at; bad = 1 }
            } else if (strict[fn] && m ~ /^cmov/) {
                print "FAIL cmov in a masked select  " at; bad = 1
            } else if (strict[fn] && m ~ /^(j|loop)/) {
                print "FAIL conditional jump in a masked select  " at; bad = 1
            } else if (m ~ /^(j|loop)/) {
                sm = setter; sub(/ .*$/, "", sm); so = setter; sub(/^[^ ]+ /, "", so)
                r = so; sub(/^.*,/, "", r)
                if (first && fn ~ /::(addmod|mulmod)$/ && m ~ /^jn?e$/ && base(sm) == "or")
                    why = "n == 0"
                else if (base(sm) == "cmp" && so ~ /^\$0x[0-9a-f]+,%[a-z0-9]+$/ && step[fn, r])
                    why = "loop counter " r
                else
                    why = ""
                if (why == "") { print "FAIL data-dependent jump  " at "  (flags from: " setter ")"; bad = 1 }
                else print "allowed (" why ")  " at "  (flags from: " setter ")"
                first = 0
            }
            if (m !~ /^(mov|lea|cmov|set|nop|j|push|pop)/) setter = m " " ops
        }
        print "checked " fn " (" n[fn] " instructions)"
    }
    if (bad) { print "check-ct-asm: FAIL"; exit 1 }
    print "check-ct-asm: ok"
}'
