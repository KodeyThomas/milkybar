"""Instructions and CPU time of `check` and `fmt --check` for the old build, a copy of it, and the new build."""
import glob, os, re, statistics, subprocess
B = {n: "/tmp/" + n for n in ("old", "copy", "new")}
FILES = ["lib/lang/ed25519.mb", "lib/lang/secp256k1.mb", "lib/lang/prims.mb", "lib/lang/chacha20_poly1305.mb", "lib/lang/ecdsa_secp256k1.mb", "lib/lang/unified/groups/secp256k1.mb",
         "lib/lang/unified/groups/ristretto255.mb", "examples/corpus/kex_static_auth_fix_ok.mb", "examples/concurrent/blind_schnorr.mb", "examples/primitives/signed_kem_ecdsa.mb"]
def count(binary, args):
    p = subprocess.run(["valgrind", "--tool=cachegrind", "--cache-sim=no", "--cachegrind-out-file=/dev/null", binary, *args], capture_output=True, text=True)
    return int(re.search(r"I\s+refs:\s+([\d,]+)", p.stderr)[1].replace(",", ""))
def cpu(binary, args):
    p = subprocess.Popen([binary, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, _, u = os.wait4(p.pid, 0)
    return (u.ru_utime + u.ru_stime) * 1000
pct = lambda a, b: f"{100 * (b - a) / a:+7.2f}%"
for args in (["check"], ["fmt", "--check"]):
    print(f"{' '.join(args):46} {'instructions':>14} {'copy':>8} {'new':>8}   {'ms':>8} {'copy':>8} {'new':>8}", flush=True)
    for path in FILES:
        n = {k: statistics.median(count(b, [*args, path]) for _ in range(5)) for k, b in B.items()}
        t = {k: [] for k in B}
        for r in range(300):
            order = list(B); order = order[r % 3:] + order[:r % 3]
            for k in order: t[k].append(cpu(B[k], [*args, path]))
        m = {k: statistics.median(v) for k, v in t.items()}
        print(f"{path:46} {n['old']:14.0f} {pct(n['old'], n['copy'])} {pct(n['old'], n['new'])}   {m['old']:8.2f} {pct(m['old'], m['copy'])} {pct(m['old'], m['new'])}", flush=True)
