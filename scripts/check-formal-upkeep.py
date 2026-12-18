#!/usr/bin/env python3
"""PR-only heuristic for formal rule upkeep (formal/core-v1.md section 8).

Compares paths changed in base...HEAD against the code and test anchors of
`covered` and `traced` rules in the base revision's formal/rules.json. If a
changed path outside formal/ touches an anchor file, the check fails unless:

- the diff contains a formal/ update: a change to any file under formal/ other
  than formal/rules.json, or a change to formal/rules.json beyond adding or
  editing deferred_gaps entries; or
- for every affected rule, formal/rules.json adds or updates a deferred_gaps
  entry naming that rule, compared with the base revision's entry.

This is a path heuristic, not a semantic check. It has no network access and
uses only Python 3 and git.

Usage: python3 scripts/check-formal-upkeep.py <base-rev> [head-rev]
       python3 scripts/check-formal-upkeep.py --self-test
Exit:  0 pass, 1 check failed or error, 2 usage error.
"""

import json
import os
import subprocess
import sys
import tempfile

ANCHOR_STATUSES = {"covered", "traced"}
RULES_PATH = "formal/rules.json"
FORMAL_PREFIX = "formal/"
SELF_PATH = os.path.abspath(__file__)


class CheckError(RuntimeError):
    pass


class GitError(RuntimeError):
    pass


def git(repo, *args, env=None):
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip().splitlines()
        raise GitError("git %s failed%s" % (
            " ".join(args),
            ": " + detail[0] if detail else "",
        ))
    return proc.stdout


def repo_root(start):
    try:
        return git(start, "rev-parse", "--show-toplevel").strip()
    except GitError as exc:
        raise CheckError("not inside a git checkout (%s)" % exc)


def load_json_at(repo, rev, path):
    try:
        raw = git(repo, "show", "%s:%s" % (rev, path))
    except GitError as exc:
        raise CheckError("cannot read %s at %s (%s)" % (path, rev, exc))
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise CheckError("%s at %s is not valid JSON: %s" % (path, rev, exc))


def changed_paths(repo, base, head):
    try:
        raw = git(
            repo,
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "%s...%s" % (base, head),
        )
    except GitError as exc:
        raise CheckError("cannot diff %s...%s (%s)" % (base, head, exc))
    return {path for path in raw.split("\0") if path}


def is_formal_path(path):
    return path == "formal" or path.startswith(FORMAL_PREFIX)


def anchors_by_rule(rules_doc):
    if not isinstance(rules_doc, dict):
        raise CheckError("%s is not a JSON object" % RULES_PATH)
    rules = rules_doc.get("rules")
    if not isinstance(rules, list):
        raise CheckError("%s has no `rules` list" % RULES_PATH)
    mapping = {}
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("status") not in ANCHOR_STATUSES:
            continue
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            continue
        files = mapping.setdefault(rule_id, set())
        for key in ("code", "tests"):
            anchors = rule.get(key, [])
            if not isinstance(anchors, list):
                continue
            for anchor in anchors:
                if not isinstance(anchor, dict):
                    continue
                path = anchor.get("file")
                if isinstance(path, str) and path:
                    files.add(path)
    return mapping


def gap_entries(rules_doc):
    if not isinstance(rules_doc, dict):
        return []
    gaps = rules_doc.get("deferred_gaps", [])
    if not isinstance(gaps, list):
        raise CheckError("%s `deferred_gaps` is not a list" % RULES_PATH)
    return [gap for gap in gaps if isinstance(gap, dict)]


def has_formal_update(base_rules, head_rules, changed):
    if not any(is_formal_path(path) for path in changed):
        return False
    other_formal = [
        path for path in changed
        if is_formal_path(path) and path != RULES_PATH
    ]
    if other_formal:
        return True
    if RULES_PATH not in changed:
        return False
    base_without_gaps = {k: v for k, v in base_rules.items() if k != "deferred_gaps"}
    head_without_gaps = {k: v for k, v in head_rules.items() if k != "deferred_gaps"}
    return base_without_gaps != head_without_gaps


def has_new_gap(base_rules, head_rules, rule_id):
    base_entries = [
        gap for gap in gap_entries(base_rules) if gap.get("rule") == rule_id
    ]
    head_entries = [
        gap for gap in gap_entries(head_rules) if gap.get("rule") == rule_id
    ]
    return any(entry not in base_entries for entry in head_entries)


def check(base, head, start):
    root = repo_root(start)
    changed = changed_paths(root, base, head)
    if not changed:
        print("formal upkeep check: ok (no changed paths in %s...%s)" % (base, head))
        return 0

    external = {path for path in changed if not is_formal_path(path)}
    if not external:
        print("formal upkeep check: ok (no non-formal/ changes)")
        return 0

    base_rules = load_json_at(root, base, RULES_PATH)
    anchors = anchors_by_rule(base_rules)
    touched = {
        rule_id: sorted(files & external)
        for rule_id, files in anchors.items()
        if files & external
    }
    if not touched:
        print("formal upkeep check: ok (no covered/traced anchor changed outside formal/)")
        return 0

    head_rules = load_json_at(root, head, RULES_PATH)
    if has_formal_update(base_rules, head_rules, changed):
        print("formal upkeep check: ok (formal/ update present)")
        return 0

    missing = sorted(
        rule_id for rule_id in touched
        if not has_new_gap(base_rules, head_rules, rule_id)
    )
    if not missing:
        print("formal upkeep check: ok (deferred_gaps entries cover affected rules)")
        return 0

    print("formal upkeep check: FAIL")
    print("formal upkeep required for rules touching changed files: %s"
          % ", ".join(missing))
    for rule_id in missing:
        print("  %s: %s" % (rule_id, ", ".join(touched[rule_id])))
    print("Update formal/core-v1.md and formal/rules.json in this PR, or add a new")
    print("or updated deferred_gaps entry for each affected rule in formal/rules.json.")
    return 1


# --- fixture self-test -----------------------------------------------------

FIXTURE_ENV = None


def fixture_env():
    global FIXTURE_ENV
    if FIXTURE_ENV is None:
        env = os.environ.copy()
        env.update({
            "GIT_AUTHOR_NAME": "Formal Upkeep Self-Test",
            "GIT_AUTHOR_EMAIL": "selftest@example.invalid",
            "GIT_COMMITTER_NAME": "Formal Upkeep Self-Test",
            "GIT_COMMITTER_EMAIL": "selftest@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        })
        FIXTURE_ENV = env
    return FIXTURE_ENV


BASE_RULES = {
    "spec_version": "fsc-1.2.0",
    "baseline_sha": "0" * 40,
    "families": {},
    "rules": [
        {
            "id": "FSC-SYN-01",
            "family": "SYN",
            "title": "covered rule",
            "status": "covered",
            "statement": "covered statement",
            "code": [{"file": "src/covered.rs", "symbol": "covered_fn"}],
            "tests": [
                {"kind": "unit", "file": "src/covered_tests.rs", "name": "covered_test"}
            ],
            "docs": [{"file": "docs/covered.md"}],
        },
        {
            "id": "FSC-VER-01",
            "family": "VER",
            "title": "traced rule",
            "status": "traced",
            "statement": "traced statement",
            "code": [{"file": "src/traced.rs", "symbol": "traced_fn"}],
            "tests": [],
            "docs": [{"file": "docs/traced.md"}],
        },
        {
            "id": "FSC-BND-01",
            "family": "BND",
            "title": "boundary rule",
            "status": "boundary",
            "statement": "boundary statement",
            "code": [{"file": "src/boundary.rs", "symbol": "boundary_fn"}],
            "tests": [],
            "docs": [],
        },
        {
            "id": "FSC-SEC-01",
            "family": "SEC",
            "title": "retired rule",
            "status": "retired",
            "retired_in": "fsc-1.2.0",
            "statement": "retired statement",
            "code": [{"file": "src/retired.rs", "symbol": "retired_fn"}],
            "tests": [],
            "docs": [],
        },
    ],
    "deferred_gaps": [],
}


def write_file(root, rel, text):
    path = os.path.join(root, *rel.split("/"))
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def write_rules(root, rules_doc):
    write_file(root, RULES_PATH, json.dumps(rules_doc, indent=2) + "\n")


def fixture_git(root, *args):
    proc = subprocess.run(
        ["git", *args],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=fixture_env(),
    )
    if proc.returncode != 0:
        raise AssertionError("fixture git %s failed: %s" % (
            " ".join(args), proc.stderr.strip()))
    return proc.stdout


def base_repo(root, rules_doc=None):
    if rules_doc is None:
        rules_doc = json.loads(json.dumps(BASE_RULES))
    fixture_git(root, "init", "-q", "-b", "main")
    write_file(root, "src/covered.rs", "fn covered_fn() {}\n")
    write_file(root, "src/covered_tests.rs", "fn covered_test() {}\n")
    write_file(root, "src/traced.rs", "fn traced_fn() {}\n")
    write_file(root, "src/boundary.rs", "fn boundary_fn() {}\n")
    write_file(root, "src/retired.rs", "fn retired_fn() {}\n")
    write_file(root, "docs/covered.md", "# covered\n")
    write_file(root, "docs/traced.md", "# traced\n")
    write_file(root, "unrelated.txt", "unrelated\n")
    write_file(root, "formal/core-v1.md", "# fixture spec\n")
    write_rules(root, rules_doc)
    commit_all(root, "base")
    return fixture_git(root, "rev-parse", "HEAD").strip()


def commit_all(root, message):
    fixture_git(root, "add", "-A")
    fixture_git(root, "commit", "-q", "-m", message)


def head_branch(root):
    fixture_git(root, "checkout", "-q", "-b", "head")


def run_script(root, *args):
    proc = subprocess.run(
        [sys.executable, SELF_PATH, *args],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=fixture_env(),
    )
    return proc.returncode, proc.stdout + proc.stderr


def expect(root, args, code, includes=(), excludes=()):
    rc, output = run_script(root, *args)
    if rc != code:
        raise AssertionError("expected exit %d, got %d\n%s" % (code, rc, output))
    for text in includes:
        if text not in output:
            raise AssertionError("expected %r in output:\n%s" % (text, output))
    for text in excludes:
        if text in output:
            raise AssertionError("unexpected %r in output:\n%s" % (text, output))


def test_unrelated_change_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "unrelated.txt", "changed\n")
    commit_all(root, "unrelated")
    expect(root, [base], 0, ("no covered/traced anchor",))


def test_only_formal_change_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "formal/core-v1.md", "# fixture spec edited\n")
    commit_all(root, "formal only")
    expect(root, [base], 0, ("no non-formal/ changes",))


def test_boundary_and_retired_pass(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/boundary.rs", "changed\n")
    write_file(root, "src/retired.rs", "changed\n")
    commit_all(root, "boundary and retired")
    expect(root, [base], 0, ("no covered/traced anchor",))


def test_doc_anchor_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "docs/covered.md", "changed\n")
    commit_all(root, "doc anchor")
    expect(root, [base], 0, ("no covered/traced anchor",))


def test_covered_code_anchor_fails(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    commit_all(root, "covered code")
    expect(root, [base], 1, ("FAIL", "FSC-SYN-01", "src/covered.rs"))


def test_covered_test_anchor_fails(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered_tests.rs", "fn covered_test() { /* edit */ }\n")
    commit_all(root, "covered test")
    expect(root, [base], 1, ("FAIL", "FSC-SYN-01", "src/covered_tests.rs"))


def test_traced_code_anchor_fails(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/traced.rs", "fn traced_fn() { /* edit */ }\n")
    commit_all(root, "traced code")
    expect(root, [base], 1, ("FAIL", "FSC-VER-01", "src/traced.rs"))


def test_deleted_anchor_fails(root):
    base = base_repo(root)
    head_branch(root)
    os.remove(os.path.join(root, "src", "covered.rs"))
    commit_all(root, "delete anchor")
    expect(root, [base], 1, ("FAIL", "FSC-SYN-01", "src/covered.rs"))


def test_renamed_anchor_fails(root):
    base = base_repo(root)
    head_branch(root)
    fixture_git(root, "mv", "src/covered.rs", "src/moved.rs")
    commit_all(root, "rename anchor")
    expect(root, [base], 1, ("FAIL", "FSC-SYN-01", "src/covered.rs"))


def test_formal_doc_update_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    write_file(root, "formal/core-v1.md", "# fixture spec edited\n")
    commit_all(root, "covered plus spec")
    expect(root, [base], 0, ("formal/ update present",))


def test_new_formal_file_update_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    write_file(root, "formal/notes.md", "new note\n")
    commit_all(root, "covered plus formal note")
    expect(root, [base], 0, ("formal/ update present",))


def test_rules_registry_update_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    rules = json.loads(json.dumps(BASE_RULES))
    rules["rules"][0]["statement"] = "updated statement"
    write_rules(root, rules)
    commit_all(root, "covered plus registry update")
    expect(root, [base], 0, ("formal/ update present",))


def test_pre_existing_gap_does_not_excuse_change(root):
    rules = json.loads(json.dumps(BASE_RULES))
    rules["deferred_gaps"] = [{
        "rule": "FSC-SYN-01",
        "reason": "existing gap",
        "pr": "owner/repo#1",
        "reviewed_by": "reviewer",
    }]
    base = base_repo(root, rules_doc=rules)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    commit_all(root, "covered with stale gap")
    expect(root, [base], 1, ("FAIL", "FSC-SYN-01"))


def test_new_gap_for_affected_rule_passes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    rules = json.loads(json.dumps(BASE_RULES))
    rules["deferred_gaps"] = [{
        "rule": "FSC-SYN-01",
        "reason": "deferred in fixture",
        "pr": "owner/repo#2",
        "reviewed_by": "reviewer",
    }]
    write_rules(root, rules)
    commit_all(root, "covered plus new gap")
    expect(root, [base], 0, ("deferred_gaps entries cover",))


def test_updated_gap_for_affected_rule_passes(root):
    rules = json.loads(json.dumps(BASE_RULES))
    rules["deferred_gaps"] = [{
        "rule": "FSC-SYN-01",
        "reason": "existing gap",
        "pr": "owner/repo#1",
        "reviewed_by": "reviewer",
    }]
    base = base_repo(root, rules_doc=rules)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    rules["deferred_gaps"][0]["pr"] = "owner/repo#2"
    write_rules(root, rules)
    commit_all(root, "covered plus updated gap")
    expect(root, [base], 0, ("deferred_gaps entries cover",))


def test_gap_for_other_rule_fails(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    rules = json.loads(json.dumps(BASE_RULES))
    rules["deferred_gaps"] = [{
        "rule": "FSC-VER-01",
        "reason": "wrong rule",
        "pr": "owner/repo#2",
        "reviewed_by": "reviewer",
    }]
    write_rules(root, rules)
    commit_all(root, "covered plus other gap")
    expect(root, [base], 1, ("FAIL", "FSC-SYN-01"))


def test_gap_for_each_of_multiple_rules(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    write_file(root, "src/traced.rs", "fn traced_fn() { /* edit */ }\n")
    rules = json.loads(json.dumps(BASE_RULES))
    rules["deferred_gaps"] = [{
        "rule": "FSC-SYN-01",
        "reason": "covered gap",
        "pr": "owner/repo#2",
        "reviewed_by": "reviewer",
    }]
    write_rules(root, rules)
    commit_all(root, "two rules, one gap")
    expect(root, [base], 1, ("FAIL", "FSC-VER-01"), excludes=("FSC-SYN-01,",))


def test_three_dot_ignores_base_branch_changes(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "unrelated.txt", "branch change\n")
    commit_all(root, "branch unrelated")
    head_sha = fixture_git(root, "rev-parse", "HEAD").strip()
    fixture_git(root, "checkout", "-q", "main")
    write_file(root, "src/covered.rs", "fn covered_fn() { /* main edit */ }\n")
    commit_all(root, "main anchor edit")
    main_sha = fixture_git(root, "rev-parse", "HEAD").strip()
    # base (main tip) advanced on an anchor file; the branch did not touch it.
    expect(root, [main_sha, head_sha], 0, ("no covered/traced anchor",))


def test_invalid_base_revision_fails(root):
    base = base_repo(root)
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    commit_all(root, "covered")
    expect(root, [base + "~50"], 1, ())  # invalid base revision -> error


def test_missing_base_rules_fails(root):
    fixture_git(root, "init", "-q", "-b", "main")
    write_file(root, "src/covered.rs", "fn covered_fn() {}\n")
    commit_all(root, "base without formal rules")
    base = fixture_git(root, "rev-parse", "HEAD").strip()
    head_branch(root)
    write_file(root, "src/covered.rs", "fn covered_fn() { /* edit */ }\n")
    commit_all(root, "anchor change")
    expect(root, [base], 1, ("cannot read formal/rules.json",))


SELF_TESTS = [
    ("unrelated change passes", test_unrelated_change_passes),
    ("only formal change passes", test_only_formal_change_passes),
    ("boundary and retired anchors pass", test_boundary_and_retired_pass),
    ("documentation anchor passes", test_doc_anchor_passes),
    ("covered code anchor fails", test_covered_code_anchor_fails),
    ("covered test anchor fails", test_covered_test_anchor_fails),
    ("traced code anchor fails", test_traced_code_anchor_fails),
    ("deleted anchor fails", test_deleted_anchor_fails),
    ("renamed anchor fails", test_renamed_anchor_fails),
    ("formal doc update passes", test_formal_doc_update_passes),
    ("new formal file update passes", test_new_formal_file_update_passes),
    ("rules registry update passes", test_rules_registry_update_passes),
    ("pre-existing gap does not excuse change", test_pre_existing_gap_does_not_excuse_change),
    ("new gap for affected rule passes", test_new_gap_for_affected_rule_passes),
    ("updated gap for affected rule passes", test_updated_gap_for_affected_rule_passes),
    ("gap for other rule fails", test_gap_for_other_rule_fails),
    ("gap for each of multiple rules", test_gap_for_each_of_multiple_rules),
    ("three-dot ignores base branch changes", test_three_dot_ignores_base_branch_changes),
    ("invalid base revision fails", test_invalid_base_revision_fails),
    ("missing base rules fails", test_missing_base_rules_fails),
]


def self_test():
    failures = 0
    for name, test in SELF_TESTS:
        try:
            with tempfile.TemporaryDirectory(prefix="formal-upkeep-") as tmp:
                test(tmp)
            print("ok  %s" % name)
        except Exception as exc:  # noqa: BLE001 - report every fixture failure
            failures += 1
            print("FAIL %s: %s" % (name, exc))
    if failures:
        print("\nself-test: %d failure(s)" % failures)
        return 1
    print("\nself-test: %d passed" % len(SELF_TESTS))
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) == 1:
        base, head = argv[0], "HEAD"
    elif len(argv) == 2:
        base, head = argv
    else:
        print("usage: check-formal-upkeep.py <base-rev> [head-rev]", file=sys.stderr)
        print("       check-formal-upkeep.py --self-test", file=sys.stderr)
        return 2
    try:
        return check(base, head, os.getcwd())
    except (CheckError, GitError) as exc:
        print("formal upkeep check: error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
