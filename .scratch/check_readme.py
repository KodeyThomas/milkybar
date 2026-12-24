import re
import subprocess
import sys
from pathlib import Path

readme = Path("README.md").read_text()
failures = []


def section(title):
    return readme.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]


block = re.search(r"```sh\n(.*?)```", section("Try it"), re.S)[1]
commands = [re.sub(r"\s+#.*$", "", line) for line in block.splitlines() if line.strip()]
commands = [c for c in commands if not c.startswith("git clone")]
script = ["bad=0"]
for command in commands:
    want = 2 if command.startswith("milkybar scan") else 0
    script.append(f"echo '=== {command}'; code=0; {command} </dev/null || code=$?")
    script.append(f'[ "$code" = {want} ] && echo "ok exit=$code" || {{ echo "BAD exit=$code want={want}"; bad=1; }}')
script.append("exit $bad")
if subprocess.run(["bash", "-c", "\n".join(script)]).returncode:
    failures.append("a quickstart command failed")


def tokens(source):
    return re.findall(r"\w+|\S", re.sub(r"//.*", "", source))


shown = re.search(r"```\n(.*?)```", section("Example"), re.S)[1]
if tokens(shown) != tokens(Path("examples/goals/unsound_no_challenge.mb").read_text()):
    failures.append("the example differs from its file")
else:
    print("ok: the example has the tokens of its file")

for row in re.findall(r"^\| `milkybar ([a-z ]+)` \|", section("Commands"), re.M):
    code = subprocess.run(["target/release/milkybar", *row.split(), "--help"], capture_output=True).returncode
    print(f"help {row}: exit {code}")
    if code:
        failures.append(f"no command `{row}`")

for failure in failures:
    print("MISMATCH:", failure)
print(f"{len(failures)} mismatch(es)")
sys.exit(1 if failures else 0)
