"""Run by gdb at an overflow: the bytes of each function in the stack, and one level of the recursion."""
import gdb, collections, os, re
gdb.execute("set pagination off"); gdb.execute("set confirm off"); gdb.execute("set backtrace limit unlimited"); gdb.execute("set print thread-events off")
gdb.execute("set exec-wrapper " + os.environ["LIMITED"])
gdb.execute("run", to_string=True)
def short(name):
    name = re.sub(r"\{closure_env#\d+\}|\{impl#\d+\}", "_", name or "?")
    while True:
        next = re.sub(r"<[^<>]*>", "", name)
        if next == name: break
        name = next
    return "::".join(name.split("::")[-2:])
frames, f = [], gdb.newest_frame()
while f is not None and f.is_valid():
    try: frames.append((short(f.name()), int(f.read_register("rsp"))))
    except gdb.error: break
    f = f.older()
sizes = [(a[0], b[1] - a[1]) for a, b in zip(frames, frames[1:])]
total = collections.Counter(); count = collections.Counter(); biggest = collections.Counter()
for name, size in sizes: total[name] += size; count[name] += 1; biggest[name] = max(biggest[name], size)
print(f"FRAMES {len(sizes)} frames, {sum(total.values()) / 1024:.0f} KiB")
for name, size in total.most_common(7): print(f"FRAMES   {size / 1024:8.0f} KiB {count[name]:5} x {size // count[name]:6} B (largest {biggest[name]:6})  {name}")
middle = sizes[len(sizes) // 2:]
top = count.most_common(1)[0][0]
names = [n for n, _ in middle]
if names.count(top) > 2:
    a = names.index(top); b = names.index(top, a + 1)
    while b + 1 < len(names) and names[a:b] != names[b:2 * b - a] and b - a < 40:
        if top not in names[b + 1:]: break
        b = names.index(top, b + 1)
    print("FRAMES   one level:", ", ".join(f"{n} {s}" for n, s in middle[a:b]), "=", sum(s for _, s in middle[a:b]), "B")
gdb.execute("kill"); gdb.execute("quit")
