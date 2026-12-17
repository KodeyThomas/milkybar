#!/usr/bin/env bash
# Truthfulness check for the documentation site:
#
#   * every ```milkybar fence marked `complete` is a full protocol and is run
#     through `milkybar check` (must pass, or fail when tagged `check-fail`);
#   * every ```text fence marked `expected` with
#     command="..." exit="N" is run against the built binary; output is
#     normalised by replacing 64-character hex values with <hex> and diffed
#     against the page, and the exit status must match.
#
# Build the CLI first: cargo build --release --locked
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}

if [ ! -x "$bin" ]; then
    echo "error: $bin is missing; run 'cargo build --release --locked' first" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is required to run check-docs.sh" >&2
    exit 1
fi

# A committed conflict marker means a bad merge shipped; it is cheap to catch here
# and it broke a release once (README.md).
markers=$(git grep -nE '^(<<<<<<< |>>>>>>> |=======$)' -- '*.md' '*.rs' '*.mb' '*.json' '*.sh' '*.yml' 2>/dev/null || true)
if [ -n "$markers" ]; then
    echo "FAIL conflict markers committed:" >&2
    echo "$markers" >&2
    exit 1
fi

# check-docs only diffs fenced output blocks against a live run, so a stale
# sentence in prose is invisible to it. These phrases described the engine before
# the structural soundness gate, generator identity and the strict two-session
# check; they must not come back into user-facing docs.
stale=$(git grep -nE '(aliases? the same Ristretto255 basepoint|alias the same basepoint|maps both declared generators|session 1 acceptance not checked|only honest session 0|checks only honest session 0|session 0 acceptance checked|the well-bound challenge keeps its|or extractor succeeded for soundness|soundness baseline not accepted|as a fresh challenge in the second transcript and recovers)' -- README.md docs 2>/dev/null || true)
if [ -n "$stale" ]; then
    echo "FAIL stale engine claims in user docs:" >&2
    echo "$stale" >&2
    exit 1
fi

python3 - "$bin" <<'PY'
import difflib
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

binary = sys.argv[1]
root = Path.cwd()
docs_dir = root / "docs"
design_dir = root / "design"
manifest_path = design_dir / "rfcs.json"
HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

if not manifest_path.is_file():
    raise SystemExit("error: design/rfcs.json is required by the RFC section")
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except json.JSONDecodeError as exc:
    raise SystemExit(f"error: design/rfcs.json is not valid JSON: {exc}")
if manifest.get("schema") != 1 or not isinstance(manifest.get("rfcs"), list):
    raise SystemExit("error: design/rfcs.json must have schema 1 and an rfcs array")

manifest_files = set()
manifest_numbers = set()
for entry in manifest["rfcs"]:
    if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
        raise SystemExit(f"error: bad entry in design/rfcs.json: {entry!r}")
    rel = entry["file"]
    if rel in manifest_files:
        raise SystemExit(f"error: duplicate design/rfcs.json entry for {rel}")
    manifest_files.add(rel)
    number = entry.get("number")
    if not isinstance(number, int) or number < 1:
        raise SystemExit(f"error: design/rfcs.json entry {rel} needs a positive integer number")
    if number in manifest_numbers:
        raise SystemExit(f"error: duplicate RFC number {number} in design/rfcs.json")
    manifest_numbers.add(number)
    if entry.get("status") not in {"draft", "proposed", "accepted", "merged", "superseded"}:
        raise SystemExit(f"error: design/rfcs.json entry {rel} has invalid status {entry.get('status')!r}")

design_files = sorted(
    p.relative_to(root).as_posix() for p in design_dir.glob("*.md")
)
missing_manifest = [rel for rel in design_files if rel not in manifest_files]
stale_manifest = [rel for rel in sorted(manifest_files) if not (root / rel).is_file()]
if missing_manifest or stale_manifest:
    if missing_manifest:
        print("FAIL design/rfcs.json is missing design document(s):", file=sys.stderr)
        for rel in missing_manifest:
            print(f"  missing manifest entry: {rel}", file=sys.stderr)
    if stale_manifest:
        print("FAIL design/rfcs.json lists missing design document(s):", file=sys.stderr)
        for rel in stale_manifest:
            print(f"  manifest file does not exist: {rel}", file=sys.stderr)
    sys.exit(1)

def normalize(text: str) -> str:
    text = text.replace("\r\n", "\n")
    text = HEX_RE.sub("<hex>", text)
    return text.rstrip("\n")

def parse_fences(path: Path):
    """Yield (line_number, info, content) for top-level ``` fences."""
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            info = line[3:].strip()
            start = i + 1
            body = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                body.append(lines[i])
                i += 1
            if i >= len(lines):
                raise SystemExit(f"{path.relative_to(root)}:{start}: unterminated code fence")
            yield start, info, "\n".join(body)
        i += 1

def meta_tokens(info: str):
    try:
        tokens = shlex.split(info)
    except ValueError as exc:
        raise SystemExit(f"bad fence info {info!r}: {exc}")
    return tokens

def meta_map(tokens):
    out = {}
    for tok in tokens:
        if "=" in tok:
            key, value = tok.split("=", 1)
            out[key] = value
    return out

docs = []
for path in sorted(docs_dir.rglob("*.md")):
    rel_parts = path.relative_to(root).parts
    if "node_modules" in rel_parts or ".vitepress" in rel_parts:
        continue
    if rel_parts[:3] == ("docs", "rfcs", "records") or rel_parts == ("docs", "rfcs", "index.md"):
        continue
    docs.append(path)

if not docs:
    raise SystemExit("error: no documentation pages found under docs/")

complete_blocks = []
expected_blocks = []
for path in docs:
    rel = path.relative_to(root)
    for line_no, info, content in parse_fences(path):
        tokens = meta_tokens(info)
        if not tokens:
            continue
        lang = tokens[0]
        if lang == "milkybar" and "complete" in tokens[1:]:
            complete_blocks.append((rel, line_no, "check-fail" in tokens[1:], content))
        elif lang == "text" and "expected" in tokens[1:]:
            meta = meta_map(tokens[1:])
            if "command" not in meta or "exit" not in meta:
                raise SystemExit(
                    f"{rel}:{line_no}: expected text fence needs command=\"...\" and exit=\"N\""
                )
            try:
                wanted_exit = int(meta["exit"])
            except ValueError:
                raise SystemExit(f"{rel}:{line_no}: exit= must be an integer, got {meta['exit']!r}")
            expected_blocks.append((rel, line_no, meta["command"], wanted_exit, content))

failures = 0
print(f"check-docs: {len(complete_blocks)} complete protocol block(s), "
      f"{len(expected_blocks)} expected output block(s)")

with tempfile.TemporaryDirectory(prefix="milkybar-docs-") as tmp:
    for idx, (rel, line_no, expect_fail, content) in enumerate(complete_blocks, 1):
        mb = Path(tmp) / f"block-{idx}.mb"
        mb.write_text(content + "\n", encoding="utf-8")
        proc = subprocess.run(
            [binary, "check", str(mb)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if expect_fail and proc.returncode == 0:
            failures += 1
            print(f"FAIL {rel}:{line_no}: complete block tagged check-fail passed check", file=sys.stderr)
        elif not expect_fail and proc.returncode != 0:
            failures += 1
            print(f"FAIL {rel}:{line_no}: complete block failed check "
                  f"(exit {proc.returncode})", file=sys.stderr)
            detail = (proc.stdout + proc.stderr).strip()
            if detail:
                print(detail, file=sys.stderr)

cache = {}
for rel, line_no, command, wanted_exit, page_content in expected_blocks:
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        failures += 1
        print(f"FAIL {rel}:{line_no}: bad command {command!r}: {exc}", file=sys.stderr)
        continue
    if not argv:
        failures += 1
        print(f"FAIL {rel}:{line_no}: empty command", file=sys.stderr)
        continue
    key = command
    if key not in cache:
        proc = subprocess.run(
            [binary] + argv,
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        cache[key] = (proc.returncode, normalize(proc.stdout))
    actual_exit, actual = cache[key]
    expected_text = normalize(page_content)
    problems = []
    if actual_exit != wanted_exit:
        problems.append(f"exit status {actual_exit} != expected {wanted_exit}")
    if actual != expected_text:
        diff = "\n".join(
            difflib.unified_diff(
                expected_text.splitlines(),
                actual.splitlines(),
                fromfile=f"{rel}:{line_no} expected",
                tofile=f"actual: milkybar {command}",
                lineterm="",
            )
        )
        problems.append("output differs:\n" + diff)
    if problems:
        failures += 1
        print(f"FAIL {rel}:{line_no}: command: {command}", file=sys.stderr)
        for problem in problems:
            print("  " + problem.replace("\n", "\n  "), file=sys.stderr)

if failures:
    print(f"check-docs: {failures} failure(s)", file=sys.stderr)
    sys.exit(1)
print("docs ok")
PY
