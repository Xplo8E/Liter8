#!/usr/bin/env python3
"""Synthetic Git histories for the read-only PR policy."""

from pathlib import Path
import subprocess
import tempfile
import unittest

import check


CODE_BLOCK = """func measuredOne(_ value: Int) -> Int { return value + 101 }
func measuredTwo(_ value: Int) -> Int { return value + 202 }
func measuredThree(_ value: Int) -> Int { return value + 303 }
func measuredFour(_ value: Int) -> Int { return value + 404 }
func measuredFive(_ value: Int) -> Int { return value + 505 }
func measuredSix(_ value: Int) -> Int { return value + 606 }
func measuredSeven(_ value: Int) -> Int { return value + 707 }
"""


def event(base_sha: str, head_sha: str, base_ref: str = "dev", head_ref: str = "feature",
          head_repo_id: int = 42) -> dict:
    upstream = {"id": check.UPSTREAM_ID, "full_name": "Xplo8E/Liter8"}
    return {
        "repository": upstream,
        "pull_request": {
            "base": {"ref": base_ref, "sha": base_sha, "repo": upstream},
            "head": {"ref": head_ref, "sha": head_sha,
                     "repo": {"id": head_repo_id, "full_name": "fork/Liter8"}},
        },
    }


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Policy Test")
        self.git("config", "user.email", "policy@example.invalid")
        self.write("README.md", "# Project\n")
        self.base = self.commit("base")
        self.repo = check.GitRepo(self.root)

    def git(self, *args):
        result = subprocess.run(["git", "-C", str(self.root), *args], check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return result.stdout.decode().strip()

    def write(self, path, content):
        dest = self.root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content if isinstance(content, bytes) else content.encode())

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def inspect(self, base, head, **kwargs):
        pr, merge_base, _, head_sha, changes = check.snapshot(event(base, head, **kwargs), self.repo)
        errors, notes = check.objective(self.repo, pr, merge_base, head_sha, changes)
        return errors, notes, merge_base, changes

    def test_fork_feature_to_dev_and_same_repo_dev_to_main(self):
        self.write("docs/note.md", "Small correction.\n")
        head = self.commit("docs")
        errors, _, _, _ = self.inspect(self.base, head)
        self.assertEqual(errors, [])
        errors, _, _, _ = self.inspect(self.base, head, base_ref="main", head_ref="dev",
                                       head_repo_id=check.UPSTREAM_ID)
        self.assertEqual(errors, [])  # Merge authority is a separate ruleset decision.

    def test_wrong_base_and_fork_named_dev_then_base_edit(self):
        self.write("docs/note.md", "Correction.\n")
        head = self.commit("docs")
        for source, repo_id in (("feature", check.UPSTREAM_ID), ("dev", 42)):
            errors, _, _, _ = self.inspect(self.base, head, base_ref="main", head_ref=source,
                                           head_repo_id=repo_id)
            self.assertIn("Edit this PR's base to dev", errors[0])
        errors, _, _, _ = self.inspect(self.base, head, base_ref="dev", head_ref="dev")
        self.assertEqual(errors, [])

    def test_missing_base_and_incomplete_diff_fail_closed(self):
        bad = event(self.base, self.base)
        bad["pull_request"]["base"]["sha"] = None
        with self.assertRaisesRegex(check.PolicyUnavailable, "required base SHA"):
            check.snapshot(bad, self.repo)
        bad = event(self.base, "0" * 40)
        with self.assertRaisesRegex(check.PolicyUnavailable, "incomplete PR diff"):
            check.snapshot(bad, self.repo)

    def test_new_prohibited_artifact_then_deletion(self):
        self.write(".build/generated.bin", b"\x00\x01")
        self.write("nested/.build/generated.bin", b"\x00\x01")
        added = self.commit("add artifact")
        errors, _, _, _ = self.inspect(self.base, added)
        self.assertTrue(any(".build/generated.bin" in error for error in errors))
        self.assertTrue(any("nested/.build/generated.bin" in error for error in errors))
        (self.root / ".build/generated.bin").unlink()
        (self.root / "nested/.build/generated.bin").unlink()
        deleted = self.commit("remove artifact")
        errors, _, _, _ = self.inspect(added, deleted)
        self.assertEqual(errors, [])

    def test_docs_rename_with_spaces_and_binary_are_deterministic(self):
        self.write("docs/old name.md", "A valid Markdown hard break.  \n")
        old = self.commit("old docs")
        self.git("mv", "docs/old name.md", "docs/new name.md")
        self.write("docs/blob.bin", b"\x00\xff\x01")
        head = self.commit("move and add binary")
        errors, notes, _, changes = self.inspect(old, head)
        self.assertEqual(errors, [])
        self.assertTrue(any("binary" in note for note in notes))
        self.assertTrue(any(change.status == "R" and change.new == "docs/new name.md" for change in changes))

    def test_submodule_pin_change_skips_text_without_failing(self):
        path = "vendor/idevicerestore"
        self.git("update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{path}")
        self.git("commit", "-q", "-m", "first submodule pin")
        old = self.git("rev-parse", "HEAD")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{'2' * 40},{path}")
        self.git("commit", "-q", "-m", "update submodule pin")
        head = self.git("rev-parse", "HEAD")
        errors, notes, _, _ = self.inspect(old, head)
        self.assertEqual(errors, [])
        self.assertTrue(any("submodule pin" in note for note in notes))

    def test_new_whitespace_and_conflict_block_but_fenced_example_passes(self):
        self.write("scripts/example.py", "value = 1  \n<<<<<<< HEAD\nleft\n=======\nright\n>>>>>>> branch\n")
        head = self.commit("bad text")
        errors, _, _, _ = self.inspect(self.base, head)
        self.assertTrue(any("trailing whitespace" in error for error in errors))
        self.assertTrue(any("conflict marker" in error for error in errors))
        self.write("scripts/example.py", "value = 1\n")
        self.write("docs/example.md", "A hard break.  \n\n```text\n<<<<<<< HEAD\n=======\n>>>>>>> branch\n```\n")
        fixed = self.commit("valid docs")
        errors, _, _, _ = self.inspect(head, fixed)
        self.assertEqual(errors, [])

    def test_long_conflict_sides_are_rejected(self):
        self.write("scripts/long-left.sh", "<<<<<<< HEAD\n" + "echo left\n" * 201
                   + "=======\necho right\n>>>>>>> branch\n")
        self.write("scripts/long-right.sh", "<<<<<<< HEAD\necho left\n=======\n"
                   + "echo right\n" * 201 + ">>>>>>> branch\n")
        head = self.commit("unresolved long conflicts")
        errors, _, _, _ = self.inspect(self.base, head)
        self.assertTrue(any("scripts/long-left.sh:1: unresolved conflict marker block" == error
                            for error in errors))
        self.assertTrue(any("scripts/long-right.sh:1: unresolved conflict marker block" == error
                            for error in errors))

    def test_legacy_whitespace_is_untouched_and_fixture_examples_are_advisory(self):
        self.write("scripts/legacy.py", "old = 1  \n")
        old = self.commit("legacy whitespace")
        self.write("scripts/legacy.py", "old = 1  \nnew = 2\n")
        changed = self.commit("new clean line")
        errors, _, _, _ = self.inspect(old, changed)
        self.assertEqual(errors, [])
        self.write("fixtures/conflict-example.txt", "<<<<<<< HEAD\nleft  \n=======\nright\n>>>>>>> branch\n")
        fixture = self.commit("fixture example")
        errors, notes, _, _ = self.inspect(changed, fixture)
        self.assertEqual(errors, [])
        self.assertTrue(any("conflict marker" in note for note in notes))

    def test_text_lines_match_git_lf_hunk_numbers(self):
        self.write("scripts/form-feed.py", "# First section\n\f# Second section\nvalue = 1  \n")
        self.write("scripts/unicode-separator.py", "# First\u2028continued\nvalue = 1  \n")
        self.write("scripts/crlf.py", "# First\r\nvalue = 1  \r\n")
        head = self.commit("text with non-LF separators")
        errors, _, _, _ = self.inspect(self.base, head)
        self.assertIn("scripts/form-feed.py:3: newly introduced trailing whitespace", errors)
        self.assertIn("scripts/unicode-separator.py:2: newly introduced trailing whitespace", errors)
        self.assertIn("scripts/crlf.py:2: newly introduced trailing whitespace", errors)

    def test_new_copy_is_advisory_but_existing_or_removed_copy_is_not(self):
        self.write("Sources/original.swift", CODE_BLOCK)
        original = self.commit("one block")
        self.write("Sources/copied.swift", CODE_BLOCK)
        copied = self.commit("copy block")
        _, _, merge_base, changes = self.inspect(original, copied)
        messages, skipped = check.duplication(self.repo, merge_base, copied, changes)
        self.assertEqual(skipped, 0)
        self.assertTrue(any("Sources/copied.swift:1-6" in item and "Sources/original.swift:1-6" in item
                            for item in messages))
        self.assertEqual(len(messages), 1)
        self.write("docs/note.md", "Unrelated docs.\n")
        untouched = self.commit("docs only")
        _, _, merge_base, changes = self.inspect(copied, untouched)
        self.assertEqual(check.duplication(self.repo, merge_base, untouched, changes)[0], [])
        (self.root / "Sources/copied.swift").unlink()
        removed = self.commit("remove old copy")
        _, _, merge_base, changes = self.inspect(untouched, removed)
        self.assertEqual(check.duplication(self.repo, merge_base, removed, changes)[0], [])

    def test_whole_file_move_and_intentional_similarity_never_block(self):
        self.write("Sources/old.swift", CODE_BLOCK)
        old = self.commit("source")
        self.git("mv", "Sources/old.swift", "Sources/new.swift")
        moved = self.commit("move source")
        errors, _, merge_base, changes = self.inspect(old, moved)
        self.assertEqual(errors, [])
        self.assertEqual(check.duplication(self.repo, merge_base, moved, changes)[0], [])
        self.write("Sources/similar.swift", CODE_BLOCK)
        similar = self.commit("intentional similar implementation")
        errors, _, merge_base, changes = self.inspect(moved, similar)
        self.assertEqual(errors, [])
        self.assertTrue(check.duplication(self.repo, merge_base, similar, changes)[0])


if __name__ == "__main__":
    unittest.main()
