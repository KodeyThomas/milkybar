"""User time of `check` in release, for two builds in turn."""
import os, resource, statistics, subprocess, sys
OLD, NEW = sys.argv[1], sys.argv[2]
FILES = ["lib/lang/ed25519.mb", "lib/lang/secp256k1.mb", "lib/lang/prims.mb", "lib/lang/chacha20_poly1305.mb", "lib/lang/ecdsa_secp256k1.mb", "lib/lang/unified/groups/secp256k1.mb",
         "lib/lang/unified/groups/ristretto255.mb", "examples/corpus/kex_static_auth_fix_ok.mb", "examples/concurrent/blind_schnorr.mb", "examples/primitives/signed_kem_ecdsa.mb"]
def once(binary, path):
    p = subprocess.Popen([binary, "check", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, _, used = os.wait4(p.pid, 0)
    return (used.ru_utime + used.ru_stime) * 1000
print(f"{'file':52} {'old':>8} {'new':>8} {'change':>8}   {'old min':>8} {'new min':>8} {'change':>8}   ms of CPU time")
for path in FILES:
    times = {OLD: [], NEW: []}
    for k in range(120):
        for b in (OLD, NEW) if k % 2 else (NEW, OLD): times[b].append(once(b, path))
    a, b = (statistics.median(times[x]) for x in (OLD, NEW)); c, d = (min(times[x]) for x in (OLD, NEW))
    print(f"{path:52} {a:8.2f} {b:8.2f} {100 * (b - a) / a:+7.1f}%   {c:8.2f} {d:8.2f} {100 * (d - c) / c:+7.1f}%")
