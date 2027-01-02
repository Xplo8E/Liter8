#!/usr/bin/env python3
"""Host unit tests for device/reconcile_posterboard.sh.

Every case runs against a temporary fake container directory, so no device is
needed. The script only reads two preferences and the SQLite integrity of the
data store, so the fixtures here hold a plist pair and a throwaway database.

    python3 -m unittest Tests/test_reconcile_posterboard.py
"""

from __future__ import annotations

import plistlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "device" / "reconcile_posterboard.sh"

EXPECTED = "24B156"
STALE = "22H390"

PLIST_REL = Path("Library/Preferences/com.apple.PosterBoard.plist")
UNPROTECTED_REL = Path("Library/Preferences/com.apple.PosterBoard.unprotectedUserDefaults.plist")
STORE_REL = Path("Library/Application Support/PRBPosterExtensionDataStore")
DB_NAME = "PBFPosterExtensionDataStoreSQLiteDatabase.sqlite3"

PLIST_KEYS = {PLIST_REL: "stashedBuildVersionString", UNPROTECTED_REL: "SnapshotsBuildVersion"}


@unittest.skipUnless(sys.platform == "darwin", "the helper uses plutil, which is macOS-only")
class ReconcilePosterBoardTests(unittest.TestCase):
    def setUp(self) -> None:
        # mkdtemp (not TemporaryDirectory) keeps the path short: the preferences
        # and the versioned store already add ~100 characters of their own, and
        # the store path must stay under the SQLite path limit.
        self.tmp = Path(tempfile.mkdtemp(prefix="l8pb"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.container = self.tmp / "container"
        self.make_store(61)
        self.make_plists()

    # -- fixtures ----------------------------------------------------------

    def make_store(self, version: int, corrupt: bool = False) -> Path:
        base = self.container / STORE_REL / str(version)
        base.mkdir(parents=True)
        db = base / DB_NAME
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE poster (id INTEGER PRIMARY KEY, metadata TEXT)")
            for _ in range(200):
                conn.execute("INSERT INTO poster (metadata) VALUES (?)", ("synthetic" * 25,))
            conn.commit()
        finally:
            conn.close()
        if corrupt:
            # Clobber a later btree page: integrity_check then reports the
            # damage instead of failing to even open the database.
            with db.open("r+b") as handle:
                handle.seek(4096 * 3)
                handle.write(b"\xff" * 4096)
        return base

    def make_plists(self, stashed: str | None = STALE, snapshots: str | None = STALE) -> None:
        values: dict[Path, dict] = {
            PLIST_REL: {
                "stashedBuildVersionString": stashed,
                "StashedDeviceType": "iPhone11,6",
                "PBUnrelatedKey": "keep-me",
            },
            UNPROTECTED_REL: {
                "SnapshotsBuildVersion": snapshots,
                "StashedDeviceType": "iPhone11,6",
            },
        }
        for rel, data in values.items():
            path = self.container / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = {k: v for k, v in data.items() if v is not None}
            path.write_bytes(plistlib.dumps(payload))
            path.chmod(0o600)

    # -- helpers -----------------------------------------------------------

    def run_script(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["/bin/bash", str(SCRIPT), "--target-dir", str(self.container), *args],
            capture_output=True,
            text=True,
        )

    def read(self, rel: Path) -> dict:
        return plistlib.loads((self.container / rel).read_bytes())

    def backups(self) -> list[Path]:
        prefs = self.container / PLIST_REL.parent
        return sorted(p for p in prefs.iterdir() if ".bak." in p.name)

    def assert_untouched(self, stashed: str | None, snapshots: str | None) -> None:
        self.assertEqual(self.read(PLIST_REL).get("stashedBuildVersionString"), stashed)
        self.assertEqual(self.read(UNPROTECTED_REL).get("SnapshotsBuildVersion"), snapshots)
        self.assertEqual(self.backups(), [])

    # -- cases -------------------------------------------------------------

    def test_check_reports_mismatch_and_modifies_nothing(self) -> None:
        before = (self.container / PLIST_REL).read_bytes()
        result = self.run_script("--check", "--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f"{STALE} -> {EXPECTED}", result.stdout)
        self.assertIn("re-run with --apply", result.stdout)
        self.assertEqual((self.container / PLIST_REL).read_bytes(), before)
        self.assert_untouched(STALE, STALE)

    def test_default_mode_is_a_dry_run(self) -> None:
        result = self.run_script("--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_untouched(STALE, STALE)

    def test_apply_updates_both_keys_and_keeps_unrelated_keys(self) -> None:
        result = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        main = self.read(PLIST_REL)
        self.assertEqual(main["stashedBuildVersionString"], EXPECTED)
        self.assertEqual(main["PBUnrelatedKey"], "keep-me")
        self.assertEqual(main["StashedDeviceType"], "iPhone11,6")
        self.assertEqual(self.read(UNPROTECTED_REL)["SnapshotsBuildVersion"], EXPECTED)

        backups = self.backups()
        self.assertEqual(len(backups), 2, backups)
        restored = {}
        for backup in backups:
            restored[backup.name.split(".bak.")[0]] = plistlib.loads(backup.read_bytes())
        self.assertEqual(restored["com.apple.PosterBoard.plist"]["stashedBuildVersionString"], STALE)
        self.assertEqual(
            restored["com.apple.PosterBoard.unprotectedUserDefaults.plist"]["SnapshotsBuildVersion"],
            STALE,
        )
        # cp -p keeps the mode of the original preferences.
        self.assertEqual((self.container / PLIST_REL).stat().st_mode & 0o777, 0o600)

    def test_apply_twice_is_an_idempotent_no_op(self) -> None:
        first = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        after_first = (self.container / PLIST_REL).read_bytes()
        backups_after_first = self.backups()

        second = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("already reconciled", second.stdout)
        self.assertEqual((self.container / PLIST_REL).read_bytes(), after_first)
        self.assertEqual(self.backups(), backups_after_first)

    def test_already_current_is_a_clean_no_op(self) -> None:
        self.make_plists(stashed=EXPECTED, snapshots=EXPECTED)
        for args in ((), ("--check",), ("--apply",)):
            result = self.run_script(*args, "--expected-build", EXPECTED)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("already reconciled", result.stdout)
        self.assert_untouched(EXPECTED, EXPECTED)

    def test_corrupt_database_fails_closed(self) -> None:
        shutil.rmtree(self.container / STORE_REL)
        self.make_store(61, corrupt=True)
        result = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("integrity_check failed", result.stderr)
        self.assert_untouched(STALE, STALE)

    def test_old_store_version_fails_closed(self) -> None:
        for version in (59, 60):
            with self.subTest(version=version):
                shutil.rmtree(self.container / STORE_REL)
                self.make_store(version)
                result = self.run_script("--apply", "--expected-build", EXPECTED)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("needs >= 61", result.stderr)
                self.assert_untouched(STALE, STALE)

    def test_symlinked_plist_fails_closed(self) -> None:
        real = self.tmp / "real.plist"
        plist = self.container / PLIST_REL
        real.write_bytes(plist.read_bytes())
        before = real.read_bytes()
        plist.unlink()
        plist.symlink_to(real)

        result = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("symlink", result.stderr)
        self.assertEqual(real.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_missing_snapshots_key_is_not_invented(self) -> None:
        self.make_plists(stashed=STALE, snapshots=None)
        result = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.read(PLIST_REL)["stashedBuildVersionString"], EXPECTED)
        self.assertNotIn("SnapshotsBuildVersion", self.read(UNPROTECTED_REL))

    def test_unparsable_plist_fails_closed(self) -> None:
        (self.container / PLIST_REL).write_bytes(b"not a plist")
        result = self.run_script("--apply", "--expected-build", EXPECTED)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual((self.container / PLIST_REL).read_bytes(), b"not a plist")
        self.assertEqual(self.backups(), [])


if __name__ == "__main__":
    unittest.main()
