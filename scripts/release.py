#!/usr/bin/env python3
"""Steps of .github/workflows/release.yml.

    scripts/release.py check [--tag TAG]           what must agree at a release
    scripts/release.py pack BINARY TARGET OUT      archive a binary with its licences
    scripts/release.py quickstart ARCHIVE DIR      unpack an archive, run the README's quickstart
"""

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FONT_LICENSES = ["Geist-OFL.txt", "IoskeleyMono-OFL.txt"]
REVISION = r"milkybar-\d+\.\d+"

# file, what it states, pattern of the statement
REVISIONS = [
    ("crates/milkybar-cli/src/unified/bundle.rs", "LANGUAGE", rf'^const LANGUAGE: &str = "({REVISION})";$'),
    ("README.md", "status line", rf"<sub>Status: revision <code>({REVISION})</code>"),
    ("CHANGELOG.md", "newest heading", r"^## (.+)$"),
    ("docs/single-language/SPEC.md", "header", rf"^\*\*.*`({REVISION})` · .*\*\*$"),
]
# file, pattern that it has for as long as the maintainer has not signed off the specification
UNSIGNED = [
    ("docs/single-language/10-release.md", r"- \[ \] The maintainer has signed off the specification\."),
    ("docs/single-language/SPEC.md", r"^\*\*.*Pending maintainer signoff.*\*\*$"),
    ("README.md", r"<sub>Status: .*isn't signed off yet"),
    ("CHANGELOG.md", r"^\*\*Draft, pending maintainer signoff\.\*\*"),
]


def compiler_version(root):
    return re.search(r'^version = "(.+)"$', (root / "Cargo.toml").read_text("utf-8"), re.M)[1]


def notes_path(version):
    return f"docs/releases/v{version}.md"


def disagreements(root, tag=None):
    """Compares every statement of the version and of the language revision with Cargo.toml."""
    version = compiler_version(root)
    revision = "milkybar-" + ".".join(version.split(".")[:2])
    found = []
    if tag and tag != f"v{version}":
        found.append(f"the tag is {tag}, and Cargo.toml says {version}")
    for path, what, pattern in REVISIONS:
        stated = re.search(pattern, (root / path).read_text("utf-8"), re.M)
        stated = stated[1] if stated else "nothing"
        if stated != revision:
            found.append(f"{path}: the {what} says {stated}, and Cargo.toml needs {revision}")
    unsigned = UNSIGNED
    notes = root / notes_path(version)
    if notes.is_file():
        unsigned = [*UNSIGNED, (notes_path(version), r"isn't signed off yet")]
    else:
        found.append(f"{notes_path(version)}: there are no release notes")
    pending = {path: bool(re.search(p, (root / path).read_text("utf-8"), re.M)) for path, p in unsigned}
    if len(set(pending.values())) > 1:
        says = {True: "not signed off", False: "signed off"}
        found.append("the specification is " + ", ".join(f"{says[p]} in {f}" for f, p in pending.items()))
    return found


def linked_crates(target):
    """The packages from a registry that the compiler links into the CLI for `target`."""
    command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]
    metadata = json.loads(subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout)
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    todo = [id for id, package in packages.items() if package["name"] == "milkybar-cli"]
    linked = set()
    while todo:
        if (id := todo.pop()) not in linked:
            linked.add(id)
            for dependency in nodes[id]["deps"]:
                if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                    todo.append(dependency["pkg"])
    return sorted(
        (package for id, package in packages.items() if id in linked and package["source"]),
        key=lambda package: package["name"],
    )


def crate_notices(target):
    for package in linked_crates(target):
        directory = Path(package["manifest_path"]).parent
        files = [f for f in directory.iterdir() if re.match("LICEN[CS]E|COPY|NOTICE", f.name.upper())]
        if not files:
            sys.exit(f"{package['name']} has no licence file")
        for file in sorted(files):
            yield f"==== {package['name']} {package['version']} ({package['license']}): {file.name}\n\n"
            yield file.read_text("utf-8").strip() + "\n\n"


def pack(binary, target, out):
    name = f"milkybar-{compiler_version(ROOT)}-{target}"
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    library_notices = Path(sysroot.stdout.strip()) / "share/doc/rust/COPYRIGHT-library.html"
    with tempfile.TemporaryDirectory() as staging:
        home = Path(staging) / name
        licenses = home / "licenses"
        licenses.mkdir(parents=True)
        shutil.copy2(binary, home)
        shutil.copy(ROOT / "LICENSE", home)
        for font in FONT_LICENSES:
            shutil.copy(ROOT / "gui" / font, licenses)
        shutil.copy(library_notices, licenses / "rust-standard-library.html")
        (licenses / "rust-crates.txt").write_text("".join(crate_notices(target)), "utf-8")
        out.mkdir(parents=True, exist_ok=True)
        print(shutil.make_archive(str(out / name), "gztar", staging, name))


def quickstart_commands(readme):
    """The commands after the build in the README's quickstart, each with the exit status that its
    comment gives."""
    block = re.search(r"^## Try it$.*?^```sh$(.*?)^```$", readme, re.M | re.S)[1]
    _, commands = re.split(r"^export PATH=.*$", block, flags=re.M)
    for line in filter(None, map(str.strip, commands.splitlines())):
        command, _, comment = line.partition("#")
        status = re.search(r"\bexits (\d+)", comment)
        yield shlex.split(command), int(status[1]) if status else 0


def quickstart(archive, directory):
    shutil.unpack_archive(archive, directory)
    [home] = directory.iterdir()
    binary = home.resolve() / "milkybar"
    version = subprocess.run([binary, "--version"], check=True, stdout=subprocess.PIPE, text=True).stdout
    print(version, end="", flush=True)
    revision = re.search(REVISIONS[0][2], (ROOT / REVISIONS[0][0]).read_text("utf-8"), re.M)[1]
    if not version.startswith(f"milkybar {compiler_version(ROOT)}\nlanguage: {revision}"):
        sys.exit("the binary is not of this version")
    for (program, *args), expected in quickstart_commands((ROOT / "README.md").read_text("utf-8")):
        print("$", program, *args, flush=True)
        if program != "milkybar":
            sys.exit("the quickstart runs another program")
        status = subprocess.run([binary, *args], cwd=ROOT).returncode
        if status != expected:
            sys.exit(f"exit status {status}, and the README says {expected}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("check")
    command.add_argument("--tag")
    command = commands.add_parser("pack")
    command.add_argument("binary", type=Path)
    command.add_argument("target")
    command.add_argument("out", type=Path)
    command = commands.add_parser("quickstart")
    command.add_argument("archive", type=Path)
    command.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "check":
        if found := disagreements(ROOT, args.tag):
            sys.exit("\n".join(found))
        print(f"everything agrees on {compiler_version(ROOT)}")
    elif args.command == "pack":
        pack(args.binary, args.target, args.out)
    else:
        quickstart(args.archive, args.directory)
