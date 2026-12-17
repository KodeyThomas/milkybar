#!/usr/bin/env python3
"""Local consistency check for the formal core specification.

No network access, no third-party packages, no build and no execution of the
engine. It checks the spec files against each other and checks that cited paths,
code symbols and unit-test names still exist.

Usage: python3 formal/check-rules.py
Exit:  0 on success, 1 on one or more failures.
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORMAL = os.path.join(ROOT, "formal")
SPEC = os.path.join(FORMAL, "core-v1.md")
README = os.path.join(FORMAL, "README.md")
REGISTRY = os.path.join(FORMAL, "rules.json")

VERSION_RE = re.compile(r"^fsc-(\d+)\.(\d+)\.(\d+)$")
VERSION_FIND_RE = re.compile(r"fsc-\d+\.\d+\.\d+")
ID_RE = re.compile(r"^FSC-(SYN|WF|TYP|SEC|CM|VER|VM|FN|LOW|BND)-(\d{2})$")
ID_FIND_RE = re.compile(r"FSC-(?:SYN|WF|TYP|SEC|CM|VER|VM|FN|LOW|BND)-\d{2}")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

FAMILIES = ["SYN", "WF", "TYP", "SEC", "CM", "VER", "VM", "FN", "LOW", "BND"]
STATUSES = {"covered", "traced", "boundary", "retired"}

errors = []


def fail(message):
    errors.append(message)


def read(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def rel_ok(path):
    """A repo-relative path that stays inside the repository."""
    if os.path.isabs(path):
        return False
    resolved = os.path.realpath(os.path.join(ROOT, path))
    return resolved == ROOT or resolved.startswith(ROOT + os.sep)


def check_version(path):
    versions = sorted(set(VERSION_FIND_RE.findall(read(path))))
    if len(versions) != 1:
        fail("%s: expected exactly one spec version, found %r" % (path, versions))
        return None
    return versions[0]


def check_paths(paths, rule_id, kind):
    for path in paths:
        if not isinstance(path, str) or not path:
            fail("%s: empty %s path" % (rule_id, kind))
            continue
        if not rel_ok(path):
            fail("%s: %s path escapes the repository: %r" % (rule_id, kind, path))
            continue
        if not os.path.exists(os.path.join(ROOT, path)):
            fail("%s: %s path does not exist: %s" % (rule_id, kind, path))


def check_code(rule_id, anchors):
    for anchor in anchors:
        path = anchor.get("file")
        symbol = anchor.get("symbol")
        check_paths([path], rule_id, "code")
        if not isinstance(symbol, str) or not symbol:
            fail("%s: empty code symbol" % rule_id)
            continue
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        source = read(full)
        pattern = re.compile(
            r"\b(?:fn|struct|enum|const|trait|mod|type)\s+" + re.escape(symbol) + r"\b"
        )
        if not pattern.search(source):
            fail("%s: symbol `%s` not found in %s" % (rule_id, symbol, path))


def check_tests(rule_id, anchors):
    for anchor in anchors:
        kind = anchor.get("kind")
        path = anchor.get("file")
        name = anchor.get("name")
        if kind not in {"unit", "integration", "script"}:
            fail("%s: unknown test kind %r" % (rule_id, kind))
            continue
        check_paths([path], rule_id, "test")
        if kind == "script":
            continue
        if not isinstance(name, str) or not name:
            fail("%s: unit test anchor has no name" % rule_id)
            continue
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        if not re.search(r"\bfn\s+" + re.escape(name) + r"\s*\(", read(full)):
            fail("%s: test `%s` not found in %s" % (rule_id, name, path))


def main():
    for path in (SPEC, README, REGISTRY):
        if not os.path.exists(path):
            print("missing %s" % os.path.relpath(path, ROOT))
            return 1

    try:
        data = json.loads(read(REGISTRY))
    except ValueError as exc:
        print("rules.json: invalid JSON: %s" % exc)
        return 1

    version = data.get("spec_version")
    match = VERSION_RE.match(version or "")
    if not match:
        fail("rules.json: spec_version is not fsc-MAJOR.MINOR.PATCH: %r" % version)

    readme_version = check_version(README)
    spec_version = check_version(SPEC)
    if readme_version != version:
        fail("README version %r does not match registry %r" % (readme_version, version))
    if spec_version != version:
        fail("core-v1.md version %r does not match registry %r" % (spec_version, version))

    sha = data.get("baseline_sha")
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        fail("rules.json: baseline_sha is not a 40-character lowercase hex sha")
    elif sha not in read(SPEC):
        fail("core-v1.md does not mention the registry baseline_sha")

    families = data.get("families")
    if not isinstance(families, dict) or set(families) != set(FAMILIES):
        fail("rules.json: families must be exactly %r" % (FAMILIES,))

    rules = data.get("rules")
    if not isinstance(rules, list):
        fail("rules.json: `rules` is not a list")
        rules = []

    doc_ids = set(ID_FIND_RE.findall(read(SPEC)))
    registry_ids = set()
    status_counts = {status: 0 for status in STATUSES}

    for index, rule in enumerate(rules):
        where = "rule #%d" % index
        if not isinstance(rule, dict):
            fail("%s is not an object" % where)
            continue
        rule_id = rule.get("id")
        match = ID_RE.match(rule_id or "")
        if not match:
            fail("%s: malformed id %r" % (where, rule_id))
            continue
        if rule_id in registry_ids:
            fail("%s: duplicate id %s" % (where, rule_id))
        registry_ids.add(rule_id)

        family = match.group(1)
        if rule.get("family") != family:
            fail("%s: family %r does not match id prefix %r" % (rule_id, rule.get("family"), family))
        if family not in FAMILIES:
            fail("%s: unknown family %r" % (rule_id, family))

        status = rule.get("status")
        if status not in STATUSES:
            fail("%s: unknown status %r" % (rule_id, status))
            continue
        status_counts[status] += 1

        if not isinstance(rule.get("title"), str) or not rule["title"].strip():
            fail("%s: missing title" % rule_id)
        if not isinstance(rule.get("statement"), str) or not rule["statement"].strip():
            fail("%s: missing statement" % rule_id)

        code = rule.get("code", [])
        tests = rule.get("tests", [])
        docs = rule.get("docs", [])
        if not isinstance(code, list) or not isinstance(tests, list) or not isinstance(docs, list):
            fail("%s: code, tests and docs must be lists" % rule_id)
            continue

        check_code(rule_id, code)
        check_tests(rule_id, tests)
        check_paths(docs, rule_id, "doc")

        if status == "covered" and not tests:
            fail("%s: covered rule has no test anchor" % rule_id)
        if status in {"covered", "traced"} and not code:
            fail("%s: %s rule has no code anchor" % (rule_id, status))
        if status == "retired":
            if rule_id in doc_ids:
                fail("%s: retired rule is still normative in core-v1.md" % rule_id)
            if not isinstance(rule.get("retired_in"), str) or not VERSION_RE.match(rule["retired_in"]):
                fail("%s: retired rule needs retired_in fsc-MAJOR.MINOR.PATCH" % rule_id)

    if registry_ids != doc_ids:
        for rule_id in sorted(registry_ids - doc_ids):
            fail("%s: in rules.json but not in core-v1.md" % rule_id)
        for rule_id in sorted(doc_ids - registry_ids):
            fail("%s: in core-v1.md but not in rules.json" % rule_id)

    gaps = data.get("deferred_gaps", [])
    if not isinstance(gaps, list):
        fail("rules.json: deferred_gaps is not a list")
        gaps = []
    for index, gap in enumerate(gaps):
        where = "deferred gap #%d" % index
        if not isinstance(gap, dict):
            fail("%s is not an object" % where)
            continue
        rule_id = gap.get("rule")
        if rule_id not in registry_ids:
            fail("%s: unknown rule %r" % (where, rule_id))
        for field in ("reason", "pr", "reviewed_by"):
            if not isinstance(gap.get(field), str) or not gap[field].strip():
                fail("%s: %s is empty" % (where, field))

    print("spec version: %s" % version)
    print("baseline:     %s" % sha)
    print("rules:        %d (%s)" % (
        len(rules),
        ", ".join("%s %d" % (status, status_counts[status]) for status in sorted(STATUSES)),
    ))
    print("deferred:     %d" % len(gaps))

    if errors:
        print("\n%d failure(s):" % len(errors))
        for message in errors:
            print("  - %s" % message)
        return 1

    print("\nok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
