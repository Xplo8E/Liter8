#!/usr/bin/env python3
"""Read-only PR policy checks. Git objects are data; no PR code is executed."""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys


UPSTREAM_ID = 1368069162  # Xplo8E/Liter8 GitHub repository ID.
UPSTREAM_NAME = "xplo8e/liter8"
SHA = re.compile(r"[0-9a-f]{40}\Z")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)
BLOCK_LINES = 6
MAX_ADVISORIES = 8
CODE_SUFFIXES = {".swift", ".py", ".sh", ".zsh", ".c", ".h", ".m", ".mm", ".cpp"}
POLICY_PATHS = {
    "AGENTS.md", "docs/CONTRIBUTING.md", "docs/RELEASE_PROCESS.md",
    ".github/pull_request_template.md", ".github/workflows/liter8-policy.yml",
    "policy/check.py", "policy/README.md", "policy/test_check.py",
}
LOCAL_WORK_DIRS = {
    ".ios27", ".ios272", ".ios272b2", ".ios272r", ".ios273",
    ".ios273-pro", ".ios2721", ".ios2721-pro", ".ios2721-pro-d431",
    ".ios2721-se", ".ios274", ".ios274-pro", ".ios2731", ".ios2731-pro",
}
BUILT_PATHS = {
    "device/photoforce/pfruntimeprobe", "device/photoforce/pfwatch",
    "device/ddiwatch/ddiwatch", "device/boothelper/l8boot",
    "device/launchdhook/lhook.dylib", "device/launchdhook/systemhook.dylib",
    "device/launchdhook/sbextissue", "device/launchdhook/lhookctl",
    "device/pairingfix/l8pair.dylib", "device/coreauthfix/l8coreauth.dylib",
    "device/remotexpcfix/l8remotepairing.dylib", "device/fdrfix/l8fdr.dylib",
    "device/fdrfix/l8radio", "device/keychainprobe/l8keychain.dylib",
    "device/acmucfix/l8acmuc.dylib", "device/wififix/l8wifi.dylib",
    "device/localauthfix/l8localauth.dylib", "device/personafix/l8persona.dylib",
    "device/trustdfix/l8trustd.dylib",
}


class PolicyUnavailable(Exception):
    """The supplied PR snapshot cannot be checked deterministically."""


@dataclass(frozen=True)
class Change:
    status: str
    old: str | None
    new: str | None


class GitRepo:
    def __init__(self, root: Path):
        self.root = root
        self._tree_modes: dict[str, dict[str, str]] = {}

    def run(self, *args: str) -> bytes:
        result = subprocess.run(
            ["git", "-C", str(self.root), *args], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False,
        )
        if result.returncode:
            detail = result.stderr.decode("utf-8", "replace").strip().splitlines()
            raise PolicyUnavailable(f"git {args[0]} failed: {detail[-1] if detail else result.returncode}")
        return result.stdout

    def text(self, *args: str) -> str:
        return self.run(*args).decode("utf-8", "replace")

    def blob(self, rev: str, path: str) -> bytes:
        return self.run("show", f"{rev}:{path}")

    def tree_modes(self, rev: str) -> dict[str, str]:
        if rev not in self._tree_modes:
            modes = {}
            for entry in self.run("ls-tree", "-r", "-z", rev).split(b"\0"):
                if entry:
                    metadata, path = entry.split(b"\t", 1)
                    modes[path.decode("utf-8", "surrogateescape")] = metadata.split(b" ", 1)[0].decode("ascii")
            self._tree_modes[rev] = modes
        return self._tree_modes[rev]

    def paths(self, rev: str) -> list[str]:
        return [path for path, mode in self.tree_modes(rev).items() if mode != "160000"]

    def entry_mode(self, rev: str, path: str) -> str:
        mode = self.tree_modes(rev).get(path)
        if mode is None:
            raise PolicyUnavailable(f"incomplete PR diff: missing tree entry for {path}")
        return mode

    def changes(self, base: str, head: str) -> list[Change]:
        raw = self.run("diff", "--no-ext-diff", "--find-renames", "--name-status", "-z", base, head)
        fields = raw.split(b"\0")
        result = []
        i = 0
        while i < len(fields) and fields[i]:
            status = fields[i].decode("ascii", "replace")
            i += 1
            old = fields[i].decode("utf-8", "surrogateescape")
            i += 1
            if status.startswith(("R", "C")):
                new = fields[i].decode("utf-8", "surrogateescape")
                i += 1
                result.append(Change(status[0], old, new))
            elif status == "D":
                result.append(Change("D", old, None))
            else:
                result.append(Change(status[0], None if status == "A" else old, old))
        return result

    def added_lines(self, base: str, head: str, change: Change) -> set[int]:
        if change.new is None:
            return set()
        paths = [change.new] if change.old is None or change.old == change.new else [change.old, change.new]
        diff = self.text("diff", "--no-ext-diff", "--no-color", "--unified=0", "--find-renames",
                         base, head, "--", *paths)
        added = set()
        for start, count in HUNK.findall(diff):
            first, length = int(start), int(count or "1")
            added.update(range(first, first + length))
        return added


def snapshot(event: dict, repo: GitRepo) -> tuple[dict, str, str, str, list[Change]]:
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        raise PolicyUnavailable("pull_request payload is missing")
    base, head = pr.get("base") or {}, pr.get("head") or {}
    repository = event.get("repository") or {}
    if repository.get("id") != UPSTREAM_ID or str(repository.get("full_name", "")).lower() != UPSTREAM_NAME:
        raise PolicyUnavailable("event is not for the verified upstream repository")
    if (base.get("repo") or {}).get("id") != UPSTREAM_ID:
        raise PolicyUnavailable("PR base repository identity is missing or unexpected")
    base_sha, head_sha = base.get("sha"), head.get("sha")
    if not isinstance(base_sha, str) or not SHA.fullmatch(base_sha):
        raise PolicyUnavailable("required base SHA is missing or invalid")
    if not isinstance(head_sha, str) or not SHA.fullmatch(head_sha):
        raise PolicyUnavailable("required head SHA is missing or invalid")
    try:
        repo.run("cat-file", "-e", f"{base_sha}^{{commit}}")
        repo.run("cat-file", "-e", f"{head_sha}^{{commit}}")
        merge_base = repo.text("merge-base", base_sha, head_sha).strip()
        changes = repo.changes(merge_base, head_sha)
    except PolicyUnavailable as exc:
        raise PolicyUnavailable(f"incomplete PR diff: {exc}") from exc
    return pr, merge_base, base_sha, head_sha, changes


def route_error(pr: dict) -> str | None:
    base, head = pr.get("base") or {}, pr.get("head") or {}
    target = base.get("ref")
    if target == "dev":
        return None
    if target == "main" and head.get("ref") == "dev" and (head.get("repo") or {}).get("id") == UPSTREAM_ID:
        return None
    if target == "main":
        return "Only Xplo8E/Liter8:dev may target main. Edit this PR's base to dev; do not open a replacement PR."
    return "Ordinary PRs target dev. Edit this PR's base to dev; do not open a replacement PR."


def artifact_reason(path: str) -> str | None:
    parts = path.split("/")
    name = parts[-1].lower()
    directories = parts[:-1]
    if any(part in {".build", ".swiftpm", ".liter8", ".setup-cache"} | LOCAL_WORK_DIRS
           for part in directories):
        return "generated or local work directory"
    if any(part.startswith(".run-") or part == "__pycache__" for part in directories):
        return "generated cache or run directory"
    if name == ".ds_store" or name.endswith(".pyc"):
        return "generated cache or Finder metadata"
    if path.startswith("device/payload/"):
        return "downloaded device payload"
    if path in BUILT_PATHS or path in {".irecovery", "tools/idevicerestore", "tools/.idevicerestore-commit"}:
        return "locally built tool or device helper"
    if path.startswith("tools/") and path.endswith(".setup-new") and len(parts) == 2:
        return "temporary tool setup output"
    if name.endswith((".ipsw", ".shsh", ".shsh2", ".im4m")) or ("apticket" in name and name.endswith(".der")):
        return "private firmware or device-bound signing artifact"
    return None


def fixture_data(path: str) -> bool:
    return path.startswith("fixtures/") or "/fixtures/" in path.lower()


def git_text_lines(data: bytes) -> list[str] | None:
    """Decode text using Git's LF line boundaries, preserving hunk line numbers."""
    if b"\0" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return []
    lines = text.split("\n")
    terminated = text.endswith("\n")
    if terminated:
        lines.pop()
    for index, line in enumerate(lines):
        if line.endswith("\r") and (index < len(lines) - 1 or terminated):
            lines[index] = line[:-1]  # Strip CR only when it precedes LF.
    return lines


def read_text(repo: GitRepo, rev: str, path: str) -> list[str] | None:
    return git_text_lines(repo.blob(rev, path))


def fence_lines(lines: list[str], path: str) -> set[int]:
    if not path.lower().endswith(".md"):
        return set()
    fenced = set()
    marker = None
    for number, line in enumerate(lines, 1):
        match = re.match(r"^\s{0,3}(`{3,}|~{3,})", line)
        if match:
            char, length = match.group(1)[0], len(match.group(1))
            if marker is None:
                marker = (char, length)
            elif marker[0] == char and length >= marker[1]:
                marker = None
        elif marker is not None:
            fenced.add(number)
    return fenced


def conflict_ranges(lines: list[str], added: set[int], fenced: set[int]) -> list[int]:
    hits = []
    start = separator = None
    for number, line in enumerate(lines, 1):
        if number in fenced:
            continue
        if line.startswith("<<<<<<< "):
            start, separator = number, None
        elif line == "=======" and start is not None and separator is None:
            separator = number
        elif line.startswith(">>>>>>> "):
            if start is not None and separator is not None and any(
                marker in added for marker in (start, separator, number)
            ):
                hits.append(start)
            start = separator = None
    return hits


def objective(repo: GitRepo, pr: dict, base: str, head: str, changes: list[Change]) -> tuple[list[str], list[str]]:
    errors, notes = [], []
    route = route_error(pr)
    if route:
        errors.append(route)
    for change in changes:
        path = change.new
        if path is None:
            continue  # Deleting a prohibited file is allowed.
        if change.status in {"A", "R", "C"}:
            reason = artifact_reason(path)
            if reason:
                errors.append(f"{path}: new path contains a {reason}; remove it from this PR")
        if repo.entry_mode(head, path) == "160000":
            notes.append(f"{path}: submodule pin; text checks skipped")
            continue
        lines = read_text(repo, head, path)
        if lines is None:
            notes.append(f"{path}: binary or non-UTF-8 data; text checks skipped")
            continue
        added = repo.added_lines(base, head, change)
        if not added:
            continue
        for number in sorted(added):
            if number > len(lines):
                raise PolicyUnavailable(f"incomplete diff for {path}: changed line {number} is absent")
            line = lines[number - 1]
            trailing = line[len(line.rstrip(" \t")):]
            markdown_break = path.lower().endswith(".md") and trailing == "  " and bool(line.strip())
            if trailing and not markdown_break:
                target = notes if fixture_data(path) else errors
                target.append(f"{path}:{number}: newly introduced trailing whitespace")
            if re.match(r"^ +\t", line):
                target = notes if fixture_data(path) else errors
                target.append(f"{path}:{number}: space before tab in indentation")
        for number in conflict_ranges(lines, added, fence_lines(lines, path)):
            target = notes if fixture_data(path) else errors
            target.append(f"{path}:{number}: unresolved conflict marker block")
    return errors, notes


def code_path(path: str) -> bool:
    return (path.startswith(("Sources/", "scripts/", "device/", "Tests/"))
            and Path(path).suffix.lower() in CODE_SUFFIXES
            and not fixture_data(path) and not path.startswith("device/payload/"))


def windows(lines: list[str]):
    for start in range(len(lines) - BLOCK_LINES + 1):
        block = tuple(line.rstrip(" \t") for line in lines[start:start + BLOCK_LINES])
        if sum(bool(line.strip()) for line in block) >= 4 and sum(len(line.strip()) for line in block) >= 120:
            yield start + 1, block


def duplication(repo: GitRepo, base: str, head: str, changes: list[Change]) -> tuple[list[str], int]:
    candidates: dict[tuple[str, ...], list[tuple[str, int]]] = defaultdict(list)
    skipped = 0
    for change in changes:
        if change.new is None or not code_path(change.new):
            continue
        if repo.entry_mode(head, change.new) == "160000":
            skipped += 1
            continue
        data = repo.blob(head, change.new)
        if len(data) > 512_000:
            skipped += 1
            continue
        lines = git_text_lines(data)
        if lines is None:
            skipped += 1
            continue
        added = repo.added_lines(base, head, change)
        for number, block in windows(lines):
            if any(n in added for n in range(number, number + BLOCK_LINES)):
                candidates[block].append((change.new, number))
    if not candidates:
        return [], skipped

    def count_at(rev: str, locations: bool):
        found = defaultdict(list if locations else int)
        for path in repo.paths(rev):
            if not code_path(path):
                continue
            data = repo.blob(rev, path)
            if len(data) > 512_000:
                continue
            lines = git_text_lines(data)
            if lines is None:
                continue
            for number, block in windows(lines):
                if block in candidates:
                    if locations:
                        found[block].append((path, number))
                    else:
                        found[block] += 1
        return found

    current = count_at(head, True)
    previous = count_at(base, False)
    messages, reported = [], []
    for block, origins in candidates.items():
        places = current[block]
        if len(places) < 2 or len(places) <= previous[block]:
            continue  # Existing duplication or a move has not increased copies.
        for origin in origins:
            other = next((place for place in places
                          if place[0] != origin[0] or abs(place[1] - origin[1]) >= BLOCK_LINES), None)
            if other is None:
                continue
            def near(left, right):
                return left[0] == right[0] and abs(left[1] - right[1]) < BLOCK_LINES

            if any((near(origin, old) and near(other, prior))
                   or (near(origin, prior) and near(other, old))
                   for old, prior in reported):
                continue
            reported.append((origin, other))
            messages.append(
                f"{origin[0]}:{origin[1]}-{origin[1] + BLOCK_LINES - 1} repeats "
                f"{other[0]}:{other[1]}-{other[1] + BLOCK_LINES - 1} "
                f"({len(places)} current copies, {previous[block]} before). "
                "Review question: can these share the existing implementation, or is the similarity intentional?"
            )
            break
        if len(messages) >= MAX_ADVISORIES:
            break
    return messages, skipped


def report(title: str, lines: list[str]) -> None:
    print(title)
    for line in lines:
        print(f"- {line}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(f"### {html.escape(title)}\n\n")
            for line in lines:
                out.write(f"- {html.escape(line)}\n")
            out.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("objective", "advisory"))
    parser.add_argument("--event", type=Path, required=True, help="GitHub PR event JSON")
    parser.add_argument("--repo", type=Path, default=Path("."), help="fetched Git repository")
    args = parser.parse_args()
    try:
        event = json.loads(args.event.read_text(encoding="utf-8"))
        repo = GitRepo(args.repo)
        pr, base, _, head, changes = snapshot(event, repo)
        if args.mode == "objective":
            errors, notes = objective(repo, pr, base, head, changes)
            report("Objective policy: FAIL" if errors else "Objective policy: PASS",
                   errors + notes if errors or notes else ["Routing, added paths and changed text checked."])
            return 1 if errors else 0
        alerts = [f"{change.new}: policy file changed; request explicit review" for change in changes
                  if change.new in POLICY_PATHS]
        duplicates, skipped = duplication(repo, base, head, changes)
        alerts.extend(duplicates)
        if skipped:
            alerts.append(f"Duplication comparison skipped {skipped} changed code file(s) over 512 KB or non-text.")
        report("Duplication advisory: REVIEW" if alerts else "Duplication advisory: no new exact blocks found",
               alerts if alerts else ["Compared changed code to the merge-base and current code tree."])
        return 0
    except (OSError, ValueError, PolicyUnavailable) as exc:
        report("Objective policy: UNAVAILABLE" if args.mode == "objective" else "Duplication advisory: UNAVAILABLE",
               [str(exc)])
        return 1 if args.mode == "objective" else 0


if __name__ == "__main__":
    sys.exit(main())
