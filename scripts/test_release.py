import shutil
import tempfile
import unittest
from pathlib import Path

import release

VERSION = release.compiler_version(release.ROOT)
REVISION = "milkybar-" + ".".join(VERSION.split(".")[:2])
NOTES = release.notes_path(VERSION)


class Check(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        stated = [path for path, *_ in release.REVISIONS + release.UNSIGNED]
        for path in {"Cargo.toml", NOTES, *stated}:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(release.ROOT / path, self.root / path)

    def change(self, path, before, after):
        text = (self.root / path).read_text("utf-8")
        self.assertIn(before, text)
        (self.root / path).write_text(text.replace(before, after, 1), "utf-8")

    def assert_only(self, part, tag=None):
        found = release.disagreements(self.root, tag)
        self.assertEqual(len(found), 1, found)
        self.assertIn(part, found[0])

    def test_this_tree_agrees(self):
        self.assertEqual(release.disagreements(self.root), [])
        self.assertEqual(release.disagreements(self.root, f"v{VERSION}"), [])

    def test_another_tag_is_refused(self):
        for tag in ["v9.9.9", VERSION, f"v{VERSION}-rc.1"]:
            self.assert_only(f"the tag is {tag}", tag)

    def test_every_statement_of_the_revision_counts(self):
        for path, before in [
            ("crates/milkybar-cli/src/unified/bundle.rs", f'LANGUAGE: &str = "{REVISION}"'),
            ("README.md", f"revision <code>{REVISION}"),
            ("CHANGELOG.md", f"## {REVISION}"),
            ("docs/single-language/SPEC.md", f"`{REVISION}` · "),
        ]:
            with self.subTest(path):
                after = before.replace(REVISION, "milkybar-9.9")
                self.change(path, before, after)
                self.assert_only(f"{path}: ")
                self.change(path, after, "")
                self.assert_only(f"{path}: ")
                shutil.copy(release.ROOT / path, self.root / path)

    def test_another_compiler_version_disagrees_with_everything(self):
        self.change("Cargo.toml", f'version = "{VERSION}"', 'version = "9.9.0"')
        found = release.disagreements(self.root)
        self.assertEqual(len(found), len(release.REVISIONS) + 1, found)

    def test_the_release_has_notes(self):
        (self.root / NOTES).unlink()
        self.assert_only("there are no release notes")

    def test_a_signoff_is_stated_everywhere(self):
        criteria = "docs/single-language/10-release.md"
        boxes = [f"- [{mark}] The maintainer has signed off the specification." for mark in " x"]
        if boxes[1] in (self.root / criteria).read_text("utf-8"):
            boxes.reverse()
        self.change(criteria, *boxes)
        self.assert_only(f"signed off in {criteria}")


class Quickstart(unittest.TestCase):
    def test_the_commands_after_the_build_are_run(self):
        readme = (
            "## Try it\n\n```sh\ncargo build\nexport PATH=x\n\n"
            "milkybar check 'a b.mb'   # names\nmilkybar scan a.mb  # exits 2: an attack\n```\n"
            "```sh\nmilkybar later\n```\n"
        )
        self.assertEqual(
            list(release.quickstart_commands(readme)),
            [(["milkybar", "check", "a b.mb"], 0), (["milkybar", "scan", "a.mb"], 2)],
        )


if __name__ == "__main__":
    unittest.main()
