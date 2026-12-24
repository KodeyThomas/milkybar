"""The smallest stack that each program passes on."""
import collections, os, re, subprocess, sys

BUILDS = dict(arg.split("=", 1) for arg in sys.argv[1:])

def passes(binary, levels, step, stage, stack):
    env = dict(os.environ, LEVELS=str(levels), STEP=str(step), STAGE=stage, STACK=str(stack))
    p = subprocess.run([binary, "--exact", "frames"], env=env, capture_output=True, timeout=300)
    out = (p.stdout + p.stderr).decode(errors="replace")
    if p.returncode and "overflowed its stack" not in out:
        print("OTHER FAILURE", levels, step, stage, stack, out[-600:], flush=True)
        sys.exit(1)
    return p.returncode == 0

def smallest(*args):
    low, high = 16, 64
    while not passes(*args, high):
        low, high = high, high * 2
        if high > 1 << 18:
            return None
    while high - low > max(16, high // 32):
        middle = (low + high) // 2
        low, high = (low, middle) if passes(*args, middle) else (middle, high)
    return high

for build, binary in BUILDS.items():
    print(f"== {build}: the smallest stack in KiB", flush=True)
    for stage in ("compile", "all"):
        for levels, steps in ((100, (1, 10, 100)), (1000, (1, 10, 50, 100)), (4000, (10, 100)), (20000, (100,))):
            for step in steps:
                if build == "debug" and levels * (100 // step) > 200_000:
                    continue
                print(f"{build:8} {stage:8} levels {levels:6} nested {step:4}: {smallest(binary, levels, step, stage)}", flush=True)

binary = BUILDS["debug"]
env = dict(os.environ, LEVELS="1000", STEP="100", STAGE="all", STACK="2048")
bt = subprocess.run(["gdb", "-q", "-batch", "-ex", "set pagination off", "-ex", "run", "-ex", "bt -frame-arguments none", "--args", binary, "--exact", "frames"], env=env, capture_output=True, timeout=600)
text = (bt.stdout + bt.stderr).decode(errors="replace")
frames = re.findall(r"^#\d+ +(?:0x[0-9a-f]+ in )?([^ (]+(?:<[^(]*>)?[^ (]*)", text, re.M)
print(f"== the overflow of the debug build on 2 MiB, 1,000 levels, 100 nested: {len(frames)} frames")
for name, count in collections.Counter(frames).most_common(25):
    print(f"{count:6} {name}")
print("\n".join(text.split("\n")[-6:])[:1500])
