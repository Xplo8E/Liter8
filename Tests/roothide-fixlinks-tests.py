#!/usr/bin/env python3
"""Host-only unit tests for RootHide symlink normalization, tweaksign, and ellekit-roothide.pin."""

import os
import plistlib
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXLINKS_PY = ROOT / "device/roothide_fixlinks.py"
FIXLINKS_SH = ROOT / "device/tweaksign/roothide-fixlinks.sh"
TWEAKSIGN_SH = ROOT / "device/tweaksign/tweaksign.sh"
ELLEKIT_ROOHTIDE_PIN = ROOT / "device/ellekit-roothide.pin"
ELLEKIT_ROOTLESS_PIN = ROOT / "device/ellekit.pin"

EXPECTED_ELLEKIT_SHA256 = (
    "741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3"
)
EXPECTED_ELLEKIT_URL = (
    "https://roothide.github.io/debfiles/ellekit_1.2-3_iphoneos-arm64e.deb"
)


def make_valid_jbroot_name(upper7: int = 0xAABBCCDDEEFF11) -> str:
    """Build a valid 24-char .jbroot-<16HEX> name passing the 64-bit XOR checksum."""
    upper7 &= 0xFFFFFFFFFFFFFF
    val = upper7 << 8
    chk = (
        ((val >> 8) & 0xFF)
        ^ ((val >> 16) & 0xFF)
        ^ ((val >> 24) & 0xFF)
        ^ ((val >> 32) & 0xFF)
        ^ ((val >> 40) & 0xFF)
        ^ ((val >> 48) & 0xFF)
        ^ ((val >> 56) & 0xFF)
    ) & 0xFF
    return f".jbroot-{val | chk:016X}"


def write_synthetic_macho(path: Path, magic: bytes = b"\xfe\xed\xfa\xcf") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(magic + b"\x00" * 16)


STUB_LDID = """#!/usr/bin/env python3
import os
import sys

args = sys.argv[1:]
mode = None
ident = None
ent_file = None
target = None

for a in args:
    if a == "-h":
        mode = "h"
    elif a == "-e":
        mode = "e"
    elif a == "-S":
        mode = "S"
    elif a.startswith("-S"):
        mode = "S"
        ent_file = a[2:]
    elif a == "-Cadhoc":
        pass
    elif a.startswith("-I"):
        ident = a[2:]
    else:
        target = a

log_path = os.environ.get("STUB_LDID_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as lf:
        lf.write(f"{mode or '?'}:{target}\\n")

if not target or not os.path.exists(target):
    sys.exit(1)

raw = open(target, "rb").read()
MARKER = b"\\nL8STUB|"
body, _, meta_bytes = raw.partition(MARKER)
flags = "flags=0x0(none)"
cur_ident = os.path.basename(target)
cur_ents = ""
if meta_bytes:
    for line in meta_bytes.decode("utf-8", errors="replace").splitlines():
        if line.startswith("FLAGS="):
            flags = line[6:]
        elif line.startswith("IDENT="):
            cur_ident = line[6:]
        elif line.startswith("ENT="):
            cur_ents = line[4:].replace("\\\\n", "\\n")

if mode == "h":
    print(f"CodeDirectory version=20400 {flags}")
    print(f"Identifier={cur_ident}")
    sys.exit(0)

if mode == "e":
    if cur_ents:
        print(cur_ents)
        sys.exit(0)
    sys.exit(1)

if mode == "S":
    new_ident = ident or os.path.basename(target)
    new_ents = ""
    if ent_file and os.path.isfile(ent_file):
        new_ents = open(ent_file, "r", encoding="utf-8").read().strip()
    escaped_ents = new_ents.replace("\\n", "\\\\n")
    meta = f"FLAGS=flags=0x2(adhoc)\\nIDENT={new_ident}\\n"
    if escaped_ents:
        meta += f"ENT={escaped_ents}\\n"
    with open(target, "wb") as tf:
        tf.write(body + MARKER + meta.encode("utf-8"))
    sys.exit(0)

sys.exit(1)
"""


def set_stub_macho_metadata(
    path: Path, flags: str = "flags=0x0(none)", ident: str | None = None, ents: str = ""
) -> None:
    raw = path.read_bytes()
    body, _, _ = raw.partition(b"\nL8STUB|")
    ident_val = ident or path.name
    meta = f"FLAGS={flags}\nIDENT={ident_val}\n"
    if ents:
        meta += f"ENT={ents.strip().replace(chr(10), '\\\\n')}\n"
    path.write_bytes(body + b"\nL8STUB|" + meta.encode("utf-8"))


def get_stub_macho_metadata(path: Path) -> tuple[str, str, str]:
    raw = path.read_bytes()
    _, _, meta_bytes = raw.partition(b"\nL8STUB|")
    flags = "flags=0x0(none)"
    ident = path.name
    ents = ""
    if meta_bytes:
        for line in meta_bytes.decode("utf-8", errors="replace").splitlines():
            if line.startswith("FLAGS="):
                flags = line[6:]
            elif line.startswith("IDENT="):
                ident = line[6:]
            elif line.startswith("ENT="):
                ents = line[4:].replace("\\n", "\n")
    return flags, ident, ents


class RoothideFixlinksTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="l8-roothide-fixlinks-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.jbname = make_valid_jbroot_name(0xAABBCCDDEEFF11)
        self.jbroot = self.tmp / self.jbname
        self.jbroot.mkdir()

    def _populate_sample_tree(self, root: Path) -> None:
        write_synthetic_macho(root / "usr/lib/ellekit/libinjector.dylib", b"\xfe\xed\xfa\xcf")
        write_synthetic_macho(root / "usr/lib/ellekit/MobileSafety.dylib", b"\xcf\xfa\xed\xfe")
        write_synthetic_macho(root / "usr/lib/libellekit.dylib", b"\xca\xfe\xba\xbe")
        write_synthetic_macho(root / "usr/bin/dash", b"\xfe\xed\xfa\xcf")
        write_synthetic_macho(
            root / "Library/PreferenceBundles/Foo.bundle/Foo", b"\xbe\xba\xfe\xca"
        )
        (root / "Library/PreferenceBundles/Foo.bundle/Info.plist").write_text(
            "<plist/>", encoding="utf-8"
        )
        (root / "bin").mkdir(parents=True, exist_ok=True)
        (root / "etc").mkdir(parents=True, exist_ok=True)
        (root / "usr/lib/TweakInject").mkdir(parents=True, exist_ok=True)
        (root / "Library/Frameworks/CydiaSubstrate.framework").mkdir(
            parents=True, exist_ok=True
        )

        # Internal absolute symlinks (matching ellekit 1.2-3 + Procursus)
        os.symlink("/usr/lib/ellekit/libinjector.dylib", root / "usr/lib/TweakLoader.dylib")
        os.symlink("/usr/lib/ellekit/libinjector.dylib", root / "usr/lib/TweakInject.dylib")
        os.symlink("/usr/lib/libellekit.dylib", root / "usr/lib/libsubstrate.dylib")
        os.symlink("/usr/lib/libellekit.dylib", root / "usr/lib/libhooker.dylib")
        os.symlink("/usr/lib/libellekit.dylib", root / "usr/lib/libblackjack.dylib")
        os.symlink(
            "/usr/lib/libellekit.dylib",
            root / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
        )
        os.symlink("/usr/bin/dash", root / "bin/sh")
        (root / "Applications/irisin.app").mkdir(parents=True, exist_ok=True)
        # External system symlink present in Procursus bootstraps must stay untouched
        os.symlink("/var/db/timezone/localtime", root / "etc/localtime")

    def test_fixlinks_py_normalizes_symlinks_and_synthesizes_jbroot(self):
        self._populate_sample_tree(self.jbroot)

        # --check must fail before fixing
        pre = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(pre.returncode, 0, f"expected pre-fix --check to fail: {pre.stdout}")

        # Fix pass
        run = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, f"fix failed: {run.stderr}\n{run.stdout}")

        # Verify relative symlinks & resolution
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakLoader.dylib"),
            "ellekit/libinjector.dylib",
        )
        self.assertTrue((self.jbroot / "usr/lib/TweakLoader.dylib").exists())
        self.assertEqual(
            (self.jbroot / "usr/lib/TweakLoader.dylib").resolve(),
            (self.jbroot / "usr/lib/ellekit/libinjector.dylib").resolve(),
        )
        self.assertEqual(
            os.readlink(
                self.jbroot / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
            ),
            "../../../usr/lib/libellekit.dylib",
        )
        self.assertTrue(
            (
                self.jbroot / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
            ).exists()
        )
        self.assertEqual(os.readlink(self.jbroot / "bin/sh"), "../usr/bin/dash")
        self.assertTrue((self.jbroot / "bin/sh").exists())
        # External system symlink must remain untouched
        self.assertEqual(
            os.readlink(self.jbroot / "etc/localtime"),
            "/var/db/timezone/localtime",
        )

        # Verify .jbroot links at root and every Mach-O / runtime dir
        self.assertEqual(os.readlink(self.jbroot / ".jbroot"), ".")
        self.assertEqual(os.readlink(self.jbroot / "bin/.jbroot"), "../.jbroot")
        self.assertEqual(os.readlink(self.jbroot / "usr/bin/.jbroot"), "../../.jbroot")
        self.assertEqual(os.readlink(self.jbroot / "usr/lib/.jbroot"), "../../.jbroot")
        self.assertEqual(os.readlink(self.jbroot / "usr/lib/ellekit/.jbroot"), "../../../.jbroot")
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakInject/.jbroot"),
            "../../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Library/PreferenceBundles/Foo.bundle/.jbroot"),
            "../../../.jbroot",
        )
        # Non-Mach-O directory does not get spurious .jbroot
        self.assertFalse((self.jbroot / "etc/.jbroot").exists())
        # @loader_path/.jbroot resolution check from usr/lib/ellekit/
        self.assertEqual(
            (self.jbroot / "usr/lib/ellekit/.jbroot/usr/lib/libellekit.dylib").resolve(),
            (self.jbroot / "usr/lib/libellekit.dylib").resolve(),
        )

        # --check must pass after fixing
        post = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(post.returncode, 0, f"post-fix --check failed: {post.stdout}\n{post.stderr}")

        # Idempotent repeat run
        repeat = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        post2 = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(post2.returncode, 0, post2.stderr)

    def test_fixlinks_py_preserves_dual_container_and_rejects_foreign_appgroup(self):
        jb_name = self.jbroot.name
        (self.jbroot / "private").mkdir(parents=True)
        os.symlink(
            f"/private/var/mobile/Containers/Shared/AppGroup/{jb_name}/var",
            self.jbroot / "private/var",
        )
        os.symlink("private/var", self.jbroot / "var")
        os.symlink("var/tmp", self.jbroot / "tmp")
        (self.jbroot / "Applications/RootHide.app").mkdir(parents=True)
        (self.jbroot / "Applications/Patcher.app").mkdir(parents=True)
        (self.jbroot / "Applications/irisin.app").mkdir(parents=True)

        res = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            os.readlink(self.jbroot / "private/var"),
            f"/private/var/mobile/Containers/Shared/AppGroup/{jb_name}/var",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/RootHide.app/.jbroot"),
            "../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/Patcher.app/.jbroot"),
            "../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/irisin.app/.jbroot"),
            "../../.jbroot",
        )

        # Foreign AppGroup .jbroot-* symlink must fail closed!
        os.symlink(
            "/private/var/mobile/Containers/Shared/AppGroup/.jbroot-1000000000000010/var",
            self.jbroot / "private/foreign_var",
        )
        bad = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("foreign .jbroot", bad.stderr)

    def test_fixlinks_py_rejects_traversal_escaping_jbroot(self):
        outside = self.tmp / "outside_secret"
        outside.write_text("secret", encoding="utf-8")
        (self.jbroot / "usr/lib").mkdir(parents=True)
        os.symlink("../../../outside_secret", self.jbroot / "usr/lib/escape")

        for extra in ([], ["--check"]):
            res = subprocess.run(
                ["python3", str(FIXLINKS_PY), str(self.jbroot), *extra],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, "relative traversal escape must fail closed")
            self.assertIn("escapes jbroot", res.stderr)
        self.assertEqual(os.readlink(self.jbroot / "usr/lib/escape"), "../../../outside_secret")

        # Also test absolute symlink with .. traversal climbing out of root
        (self.jbroot / "usr/lib/escape").unlink()
        os.symlink("/usr/../../outside_secret", self.jbroot / "usr/lib/abs_escape")
        for extra in ([], ["--check"]):
            res = subprocess.run(
                ["python3", str(FIXLINKS_PY), str(self.jbroot), *extra],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, "absolute '..' traversal must fail closed")
            self.assertIn("'..' traversal", res.stderr)

        # Forbidden /var/jb target in roothide tree must fail closed
        (self.jbroot / "usr/lib/abs_escape").unlink()
        os.symlink("/var/jb/usr/lib/foo.dylib", self.jbroot / "usr/lib/bad_varjb")
        for extra in ([], ["--check"]):
            res = subprocess.run(
                ["python3", str(FIXLINKS_PY), str(self.jbroot), *extra],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, "/var/jb target must fail closed")
            self.assertIn("forbidden /var/jb", res.stderr)

    def test_fixlinks_py_rejects_dangling_and_non_symlink_jbroot(self):
        write_synthetic_macho(self.jbroot / "usr/lib/libellekit.dylib")
        # Regular file occupying .jbroot slot must fail closed
        (self.jbroot / "usr/lib/.jbroot").write_text("not a symlink", encoding="utf-8")
        res = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0, "non-symlink .jbroot must fail closed")
        self.assertIn("non-symlink blocks .jbroot", res.stderr)

        # Replace with valid .jbroot, add dangling symlink in usr/lib -> --check must fail
        (self.jbroot / "usr/lib/.jbroot").unlink()
        fix = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix.returncode, 0, fix.stderr)
        os.symlink("does_not_exist.dylib", self.jbroot / "usr/lib/broken.dylib")
        chk = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(chk.returncode, 0, "dangling symlink in usr/lib must fail --check")
        self.assertIn("dangling symlink", chk.stderr)

    def test_launchdaemon_plists_valid_and_external_targets_are_clean(self):
        write_synthetic_macho(self.jbroot / "usr/bin/ok")
        (self.jbroot / "usr/bin/ok").chmod(0o755)
        ld_dir = self.jbroot / "Library/LaunchDaemons"
        ld_dir.mkdir(parents=True)
        ok_path = str(self.jbroot / "usr/bin/ok")
        with open(ld_dir / "valid.plist", "wb") as fh:
            plistlib.dump(
                {"Program": ok_path, "ProgramArguments": [ok_path, "--flag"]},
                fh,
            )
        with open(ld_dir / "external.plist", "wb") as fh:
            plistlib.dump(
                {"Program": "/bin/sh", "ProgramArguments": ["/bin/sh", "-c", "true"]},
                fh,
            )

        fix = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix.returncode, 0, f"{fix.stdout}\n{fix.stderr}")
        chk = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(chk.returncode, 0, f"{chk.stdout}\n{chk.stderr}")
        self.assertNotIn("LaunchDaemon", chk.stderr)
        self.assertNotIn("dangling", chk.stderr)

    def test_launchdaemon_plists_dangling_targets_reported_read_only(self):
        write_synthetic_macho(self.jbroot / "usr/bin/ok")
        ld_dir = self.jbroot / "Library/LaunchDaemons"
        ld_dir.mkdir(parents=True)
        ok_path = str(self.jbroot / "usr/bin/ok")
        missing_path = str(self.jbroot / "usr/bin/missing")
        app_prefix = f"/var/containers/Bundle/Application/{self.jbroot.name}"

        os.symlink("dash", self.jbroot / "usr/bin/sh")
        plists = {
            "bad-program.plist": {"Program": missing_path, "ProgramArguments": [ok_path]},
            "bad-arg.plist": {"Program": ok_path, "ProgramArguments": [f"{app_prefix}/usr/bin/missing"]},
            "bad-link.plist": {"Program": str(self.jbroot / "usr/bin/sh")},
        }
        for name, data in plists.items():
            with open(ld_dir / name, "wb") as fh:
                plistlib.dump(data, fh)
        (ld_dir / "malformed.plist").write_text("not a plist", encoding="utf-8")
        before = {
            p.name: p.read_bytes() for p in ld_dir.iterdir() if p.is_file()
        }

        for argv in ([str(self.jbroot)], [str(self.jbroot), "--check"]):
            res = subprocess.run(
                ["python3", str(FIXLINKS_PY), *argv],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, f"expected dangling report: {res.stderr}")
            self.assertIn(
                "dangling LaunchDaemon Program: Library/LaunchDaemons/bad-program.plist",
                res.stderr,
            )
            self.assertIn(
                "dangling LaunchDaemon ProgramArguments[0]: Library/LaunchDaemons/bad-arg.plist",
                res.stderr,
            )
            self.assertIn(
                "dangling LaunchDaemon Program: Library/LaunchDaemons/bad-link.plist",
                res.stderr,
            )
            self.assertIn("warning: skipping unreadable LaunchDaemon plist", res.stderr)
            self.assertIn("malformed.plist", res.stderr)
            self.assertNotIn("Traceback", res.stderr)
            self.assertNotIn("bad-program.plist Program", res.stderr)

        after = {
            p.name: p.read_bytes() for p in ld_dir.iterdir() if p.is_file()
        }
        self.assertEqual(before, after, "LaunchDaemon plists must never be modified")

    def test_dangling_symlinks_reported_in_check_mode(self):
        (self.jbroot / "usr/bin").mkdir(parents=True)
        sh = self.jbroot / "usr/bin/sh"
        os.symlink("dash", sh)
        chk_rel = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(chk_rel.returncode, 0)
        self.assertIn("dangling symlink: usr/bin/sh -> dash", chk_rel.stderr)

        sh.unlink()
        os.symlink("/usr/bin/dash", sh)
        chk_abs = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(chk_abs.returncode, 0)
        self.assertIn(
            "dangling internal absolute symlink: usr/bin/sh -> /usr/bin/dash",
            chk_abs.stderr,
        )

        sh.unlink()
        write_synthetic_macho(self.jbroot / "usr/bin/dash")
        os.symlink("dash", sh)
        fix = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix.returncode, 0, f"{fix.stdout}\n{fix.stderr}")
        chk_ok = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(chk_ok.returncode, 0, f"{chk_ok.stdout}\n{chk_ok.stderr}")
        self.assertNotIn("dangling", chk_ok.stderr)

    def test_usr_bin_sh_dangling_when_dash_missing_under_jbroot_hop(self):
        # bin/.jbroot is a valid one-level-up hop, so a plain os.path.exists on
        # bin/sh succeeds even when usr/bin/dash is gone. --check must still
        # report the link as dangling (ROUND11_DASH_XRASH_SHSHD.md 1.4).
        root = self.jbroot
        (root / "bin").mkdir(parents=True)
        (root / "usr/bin").mkdir(parents=True)
        (root / ".jbroot").symlink_to(".")
        (root / "bin/.jbroot").symlink_to("../.jbroot")
        (root / "usr/bin/.jbroot").symlink_to("../../.jbroot")
        write_synthetic_macho(root / "usr/bin/zsh")
        (root / "bin/sh").symlink_to(".jbroot/usr/bin/dash")
        (root / "usr/bin/sh").symlink_to(".jbroot/usr/bin/dash")

        before = {
            str(p.relative_to(root)): os.readlink(p)
            for p in root.rglob("*")
            if p.is_symlink()
        }
        res = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("dangling symlink: bin/sh -> .jbroot/usr/bin/dash", res.stderr)
        self.assertIn("dangling symlink: usr/bin/sh -> .jbroot/usr/bin/dash", res.stderr)
        # Fix mode normalizes the .jbroot links but must never repoint a link whose
        # target is missing: the package owns usr/bin/dash, not this script.
        fix = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix.returncode, 0, fix.stderr)
        after = {
            str(p.relative_to(root)): os.readlink(p)
            for p in root.rglob("*")
            if p.is_symlink()
        }
        self.assertEqual(before, after, "fix mode must not rewrite a dangling target")

        # Healthy tree: the same links pass once dash exists.
        write_synthetic_macho(root / "usr/bin/dash")
        ok = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertNotIn("dangling", ok.stderr)

    def test_shshd_plist_program_check_and_fix_mode_repair(self):
        root = self.jbroot
        for rel in ("bin", "usr/bin", "usr/sbin", "usr/libexec", "Library/LaunchDaemons"):
            (root / rel).mkdir(parents=True)
        (root / ".jbroot").symlink_to(".")
        for rel in ("bin", "usr/bin", "usr/sbin", "usr/libexec"):
            depth = len(rel.split("/"))
            (root / rel / ".jbroot").symlink_to("../" * depth + ".jbroot")

        wrapper = root / "usr/libexec/shshd-wrapper"
        wrapper.write_text("#!/bin/sh\nexec /var/jb/usr/sbin/shshd $@\n", encoding="utf-8")
        wrapper.chmod(0o755)
        shshd = root / "usr/sbin/shshd"
        write_synthetic_macho(shshd)
        shshd.chmod(0o4755)
        (root / "usr/bin/dash").write_text("dash", encoding="utf-8")
        (root / "bin/sh").symlink_to(".jbroot/usr/bin/dash")
        (root / "usr/bin/sh").symlink_to(".jbroot/usr/bin/dash")

        plist = root / "Library/LaunchDaemons/us.diatr.shshd.plist"
        unrelated = root / "Library/LaunchDaemons/com.example.other.plist"
        with open(plist, "wb") as fh:
            plistlib.dump(
                {
                    "Label": "us.diatr.shshd",
                    "Program": ".jbroot/bin/sh",
                    "ProgramArguments": [".jbroot/usr/bin/sh", ".jbroot/usr/libexec/shshd-wrapper"],
                    "RunAtLoad": True,
                },
                fh,
            )
        with open(unrelated, "wb") as fh:
            plistlib.dump({"Label": "com.example.other", "Program": "/bin/sh"}, fh)
        original = plist.read_bytes()
        unrelated_before = unrelated.read_bytes()

        # --check reports and changes nothing.
        chk = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(chk.returncode, 0, chk.stdout)
        self.assertIn(
            "us.diatr.shshd runs shshd through a shell wrapper",
            chk.stderr,
        )
        self.assertEqual(plist.read_bytes(), original, "--check must not rewrite the plist")

        # Fix mode repoints Program at the setuid binary and drops the wrapper args.
        fix = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix.returncode, 0, fix.stderr)
        self.assertIn("1 daemon plist(s) repaired", fix.stdout)
        repaired = plistlib.loads(plist.read_bytes())
        self.assertEqual(repaired["Program"], str(root / "usr/sbin/shshd"))
        self.assertNotIn("ProgramArguments", repaired)
        self.assertEqual(repaired["Label"], "us.diatr.shshd")
        self.assertEqual(repaired["RunAtLoad"], True)
        self.assertEqual(plist.stat().st_mode & 0o777, 0o644)
        self.assertEqual(unrelated.read_bytes(), unrelated_before)

        again = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("0 daemon plist(s) repaired", again.stdout)

        # Missing usr/sbin/shshd is reported, never "repaired" into a dead Program.
        shshd.unlink()
        with open(plist, "wb") as fh:
            plistlib.dump(
                {
                    "Label": "us.diatr.shshd",
                    "Program": ".jbroot/bin/sh",
                    "ProgramArguments": [".jbroot/usr/bin/sh", ".jbroot/usr/libexec/shshd-wrapper"],
                },
                fh,
            )
        dead = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(root)],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(dead.returncode, 0, dead.stdout)
        self.assertIn("usr/sbin/shshd is missing or not executable", dead.stderr)

    def test_fixlinks_py_rejects_invalid_jbroot_name_without_allow_staging(self):
        bad_names = [
            ".jbroot-0000000000000000",  # zero value invalid
            ".jbroot-" + self.jbname[8:].lower(),  # lowercase invalid
            ".jbroot-11223344556677FF",  # wrong checksum
            ".jbroot-SHORT",
            "staging_dir",
        ]
        for name in bad_names:
            d = self.tmp / name
            d.mkdir(exist_ok=True)
            res = subprocess.run(
                ["python3", str(FIXLINKS_PY), str(d)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, f"expected {name} to be rejected")
            self.assertIn("invalid jbroot directory name", res.stderr)

        # Staging name allowed only with --allow-staging-name
        staging = self.tmp / "staging_dir"
        write_synthetic_macho(staging / "usr/lib/foo.dylib")
        ok = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(staging), "--allow-staging-name"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(os.readlink(staging / "usr/lib/.jbroot"), "../../.jbroot")

        # Symlinked jbroot directory itself must always be rejected
        sym_jb = self.tmp / make_valid_jbroot_name(0x99887766554433)
        os.symlink(self.jbroot, sym_jb)
        res = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(sym_jb), "--allow-staging-name"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0, "symlinked jbroot must fail closed")
        self.assertIn("must not be a symlink", res.stderr)

    def test_roothide_fixlinks_sh_passes_py_check(self):
        self._populate_sample_tree(self.jbroot)
        # Simulate iOS binaries inside <jbroot>/usr/bin that would fail/SIGKILL if executed on macOS host
        for tool in ("rm", "readlink", "find", "ln", "od"):
            fake_ios = self.jbroot / "usr/bin" / tool
            write_synthetic_macho(fake_ios)
            fake_ios.chmod(0o755)
        hook = self.jbroot / "usr/libexec/liter8/roothide-fixlinks"
        hook.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXLINKS_SH, hook)
        hook.chmod(0o755)

        pre = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(pre.returncode, 0)

        res = subprocess.run(["/bin/sh", str(hook)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"roothide-fixlinks.sh failed: {res.stderr}\n{res.stdout}")

        post = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(post.returncode, 0, f"check after .sh failed: {post.stdout}\n{post.stderr}")
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/irisin.app/.jbroot"),
            "../../.jbroot",
        )

        # Negative: hook invoked inside invalid directory name must fail closed
        bad = self.tmp / ".jbroot-0000000000000000/usr/libexec/liter8/roothide-fixlinks"
        bad.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXLINKS_SH, bad)
        bad.chmod(0o755)
        bad_res = subprocess.run(["/bin/sh", str(bad)], capture_output=True, text=True)
        self.assertNotEqual(bad_res.returncode, 0)

    def test_tweaksign_sh_rootless_and_roothide_modes(self):
        stub_bin = self.tmp / "stub_bin"
        stub_bin.mkdir()
        stub_ldid = stub_bin / "ldid"
        stub_ldid.write_text(STUB_LDID, encoding="utf-8")
        stub_ldid.chmod(0o755)
        ldid_log = self.tmp / "ldid.log"

        env_with_stub = os.environ.copy()
        env_with_stub["PATH"] = f"{stub_bin}:{env_with_stub.get('PATH', '/usr/bin:/bin')}"
        env_with_stub["STUB_LDID_LOG"] = str(ldid_log)

        # 1. RootHide mode: invoke from <jbroot>/usr/libexec/liter8/tweaksign
        ts = self.jbroot / "usr/libexec/liter8/tweaksign"
        ts.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(TWEAKSIGN_SH, ts)
        ts.chmod(0o755)

        tweak_unsigned = self.jbroot / "usr/lib/TweakInject/custom.dylib"
        tweak_signed = self.jbroot / "usr/lib/TweakInject/already.dylib"
        ek_inj = self.jbroot / "usr/lib/ellekit/libinjector.dylib"
        ek_safe = self.jbroot / "usr/lib/ellekit/MobileSafety.dylib"
        ek_lib = self.jbroot / "usr/lib/libellekit.dylib"
        pref_bin = self.jbroot / "Library/PreferenceBundles/Foo.bundle/Foo"
        pref_plist = self.jbroot / "Library/PreferenceBundles/Foo.bundle/Info.plist"

        write_synthetic_macho(tweak_unsigned)
        write_synthetic_macho(tweak_signed)
        write_synthetic_macho(ek_inj)
        write_synthetic_macho(ek_safe)
        write_synthetic_macho(ek_lib)
        write_synthetic_macho(pref_bin)
        pref_plist.write_text("<plist/>", encoding="utf-8")

        # Mark custom.dylib with custom identifier + entitlements
        set_stub_macho_metadata(
            tweak_unsigned,
            flags="flags=0x0(none)",
            ident="com.example.custom",
            ents="<plist><dict><key>test</key><true/></dict></plist>",
        )
        # Mark already.dylib as already ad-hoc signed
        set_stub_macho_metadata(
            tweak_signed,
            flags="flags=0x2(adhoc)",
            ident="com.example.already",
        )
        # Symlink in usr/lib must not be touched
        os.symlink("ellekit/libinjector.dylib", self.jbroot / "usr/lib/TweakLoader.dylib")

        # --list should report all 5 unsigned Mach-Os, and not already.dylib or Info.plist
        lst = subprocess.run([str(ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(lst.returncode, 0, lst.stderr)
        listed = lst.stdout.splitlines()
        self.assertTrue(any("custom.dylib" in line for line in listed), listed)
        self.assertTrue(any("libinjector.dylib" in line for line in listed), listed)
        self.assertTrue(any("MobileSafety.dylib" in line for line in listed), listed)
        self.assertTrue(any("libellekit.dylib" in line for line in listed), listed)
        self.assertTrue(any("Foo" in line for line in listed), listed)
        self.assertFalse(any("already.dylib" in line for line in listed), listed)
        self.assertFalse(any("Info.plist" in line for line in listed), listed)

        # Signing run
        ldid_log.write_text("", encoding="utf-8")
        sign = subprocess.run([str(ts)], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(sign.returncode, 0, sign.stderr)

        # Verify all 5 targets became adhoc and Info.plist / already.dylib were not signed
        for target in (tweak_unsigned, ek_inj, ek_safe, ek_lib, pref_bin):
            flags, _, _ = get_stub_macho_metadata(target)
            self.assertEqual(flags, "flags=0x2(adhoc)", f"{target} not signed: {flags}")

        _, custom_ident, custom_ents = get_stub_macho_metadata(tweak_unsigned)
        self.assertEqual(custom_ident, "com.example.custom")
        self.assertIn("<key>test</key>", custom_ents)
        log_text = ldid_log.read_text(encoding="utf-8")
        self.assertNotIn(f"S:{tweak_signed}", log_text)
        self.assertNotIn(f"S:{pref_plist}", log_text)
        self.assertNotIn("Info.plist", log_text)

        # Post-sign --list must be empty
        lst2 = subprocess.run([str(ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(lst2.returncode, 0)
        self.assertEqual(lst2.stdout.strip(), "")

        # Missing ldid: --list exits 2, default exits 0
        env_no_ldid = {"PATH": "/usr/bin:/bin"}
        if not shutil.which("ldid", path="/usr/bin:/bin"):
            r_list = subprocess.run([str(ts), "--list"], env=env_no_ldid, capture_output=True, text=True)
            self.assertEqual(r_list.returncode, 2)
            r_norm = subprocess.run([str(ts)], env=env_no_ldid, capture_output=True, text=True)
            self.assertEqual(r_norm.returncode, 0)

        # 2. Rootless preservation check: no /usr/libexec/liter8 prefix defaults to /var/jb
        # (does not fail closed when run from repo path or stdin, keeps /var/jb path)
        rootless_list = subprocess.run(
            ["/bin/sh", str(TWEAKSIGN_SH), "--list"],
            env=env_with_stub,
            capture_output=True,
            text=True,
        )
        self.assertEqual(rootless_list.returncode, 0, rootless_list.stderr)
        # Running via stdin (`sh -s -- --list`, matching finalize.sh) also works in rootless mode
        stdin_list = subprocess.run(
            ["/bin/sh", "-s", "--", "--list"],
            input=TWEAKSIGN_SH.read_text(encoding="utf-8"),
            env=env_with_stub,
            capture_output=True,
            text=True,
        )
        self.assertEqual(stdin_list.returncode, 0, stdin_list.stderr)

        # Verify /var/jb/usr/libexec/liter8/tweaksign path logic in source + sh -n + sh -x trace
        syntax = subprocess.run(["/bin/sh", "-n", str(TWEAKSIGN_SH)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        trace = subprocess.run(
            ["/bin/sh", "-x", str(TWEAKSIGN_SH), "--list"],
            env=env_with_stub,
            capture_output=True,
            text=True,
        )
        self.assertEqual(trace.returncode, 0, trace.stderr)
        self.assertIn("DIR=/var/jb/usr/lib/TweakInject", trace.stderr)
        self.assertIn("ROOTHIDE_MODE=0", trace.stderr)

        # Negative: bogus .jbroot-0000000000000000/usr/libexec/liter8/tweaksign must fail closed
        bad_ts = self.tmp / ".jbroot-0000000000000000/usr/libexec/liter8/tweaksign"
        bad_ts.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(TWEAKSIGN_SH, bad_ts)
        bad_ts.chmod(0o755)
        bad_res = subprocess.run([str(bad_ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertNotEqual(bad_res.returncode, 0)

        # Negative: symlinked valid .jbroot-<16HEX> must fail closed
        sym_jb = self.tmp / make_valid_jbroot_name(0x77665544332211)
        os.symlink(self.jbroot, sym_jb)
        sym_ts = sym_jb / "usr/libexec/liter8/tweaksign"
        sym_res = subprocess.run([str(sym_ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertNotEqual(sym_res.returncode, 0)

    def test_ellekit_roothide_pin_parses_in_bash_and_has_exact_digest(self):
        self.assertTrue(ELLEKIT_ROOHTIDE_PIN.is_file(), "missing device/ellekit-roothide.pin")
        self.assertTrue(ELLEKIT_ROOTLESS_PIN.is_file(), "missing device/ellekit.pin")

        # Syntax check in bash, zsh, and /bin/sh
        for shell in ("bash", "zsh", "/bin/sh"):
            r = subprocess.run([shell, "-n", str(ELLEKIT_ROOHTIDE_PIN)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{shell} -n failed: {r.stderr}")

        probe = subprocess.run(
            [
                "bash",
                "-c",
                (
                    f'set -e; source "{ELLEKIT_ROOHTIDE_PIN}"; '
                    'printf "URL=%s\\nSHA256=%s\\nSHA=%s\\nVER=%s\\nCOUNT=%s\\nFILES=%s\\n" '
                    '"$ELLEKIT_URL" "$ELLEKIT_SHA256" "$ELLEKIT_SHA" "$ELLEKIT_VER" '
                    '"${#ELLEKIT_FILES[@]}" "${ELLEKIT_FILES[*]}"'
                ),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        vals = dict(line.split("=", 1) for line in probe.stdout.strip().splitlines())
        self.assertEqual(vals["URL"], EXPECTED_ELLEKIT_URL)
        self.assertEqual(vals["SHA256"], EXPECTED_ELLEKIT_SHA256)
        self.assertEqual(vals["SHA"], EXPECTED_ELLEKIT_SHA256)
        self.assertEqual(vals["VER"], "1.2-3")
        self.assertEqual(vals["COUNT"], "3")
        self.assertEqual(
            vals["FILES"],
            "usr/lib/ellekit/libinjector.dylib usr/lib/ellekit/MobileSafety.dylib usr/lib/libellekit.dylib",
        )

    def test_host_passthrough_symlinks_are_preserved_in_py_and_sh(self):
        """Self-path host-iOS passthrough symlinks (e.g. bin/df -> /bin/df) must not become self-loops."""
        for rel in ("bin/df", "sbin/mount", "etc/hosts", "usr/share/zoneinfo"):
            link = self.jbroot / rel
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(f"/{rel}", link)

        # Real internal absolute symlink should still be converted.
        target_bin = self.jbroot / "usr/lib/ellekit/libinjector.dylib"
        write_synthetic_macho(target_bin)
        os.symlink("/usr/lib/ellekit/libinjector.dylib", self.jbroot / "usr/lib/TweakLoader.dylib")

        r_py = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_py.returncode, 0, r_py.stderr)
        r_chk = subprocess.run(
            ["python3", str(FIXLINKS_PY), "--check", str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_chk.returncode, 0, r_chk.stderr)
        for rel in ("bin/df", "sbin/mount", "etc/hosts", "usr/share/zoneinfo"):
            self.assertEqual(os.readlink(self.jbroot / rel), f"/{rel}")
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakLoader.dylib"),
            "ellekit/libinjector.dylib",
        )

        # On-device shell script must preserve the same passthrough symlinks too.
        sh_dst = self.jbroot / "usr/libexec/liter8/roothide-fixlinks"
        sh_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXLINKS_SH, sh_dst)
        sh_dst.chmod(0o755)
        r_sh = subprocess.run([str(sh_dst)], capture_output=True, text=True)
        self.assertEqual(r_sh.returncode, 0, r_sh.stderr)
        for rel in ("bin/df", "sbin/mount", "etc/hosts", "usr/share/zoneinfo"):
            self.assertEqual(os.readlink(self.jbroot / rel), f"/{rel}")

    def test_irisin_installed_layout_jbroot_and_roothidepatch_links(self):
        # Mirror live Irisin-installed RootHide packages that bypassed dpkg post-invoke:
        # Patcher.app + cctools, iCleaner.app, DynamicPatches, AltList.framework, *.roothidepatch.
        write_synthetic_macho(self.jbroot / "Applications/Patcher.app/Patcher")
        write_synthetic_macho(self.jbroot / "Applications/Patcher.app/cctools/otool")
        write_synthetic_macho(self.jbroot / "Applications/iCleaner.app/iCleaner")
        write_synthetic_macho(self.jbroot / "usr/lib/DynamicPatches/AutoPatches.dylib")
        write_synthetic_macho(self.jbroot / "Library/Frameworks/AltList.framework/AltList")
        (self.jbroot / "usr/lib/TweakInject").mkdir(parents=True, exist_ok=True)
        os.symlink(
            "/usr/lib/DynamicPatches/AutoPatches.dylib",
            self.jbroot / "Applications/iCleaner.app/iCleaner.roothidepatch",
        )
        os.symlink(
            "/usr/lib/DynamicPatches/AutoPatches.dylib",
            self.jbroot / "usr/lib/TweakInject/SpeedAds2k26.dylib.roothidepatch",
        )

        # Python normalizer fixes all missing .jbroot links and absolute *.roothidepatch symlinks.
        r_py = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_py.returncode, 0, r_py.stderr)
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/Patcher.app/.jbroot"),
            "../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/Patcher.app/cctools/.jbroot"),
            "../../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/iCleaner.app/.jbroot"),
            "../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/DynamicPatches/.jbroot"),
            "../../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Library/Frameworks/AltList.framework/.jbroot"),
            "../../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Applications/iCleaner.app/iCleaner.roothidepatch"),
            "../../usr/lib/DynamicPatches/AutoPatches.dylib",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakInject/SpeedAds2k26.dylib.roothidepatch"),
            "../DynamicPatches/AutoPatches.dylib",
        )

        # On-device shell script reaches the exact same clean state.
        for link in (
            "Applications/Patcher.app/.jbroot",
            "Applications/Patcher.app/cctools/.jbroot",
            "Applications/iCleaner.app/.jbroot",
            "usr/lib/DynamicPatches/.jbroot",
            "Library/Frameworks/AltList.framework/.jbroot",
        ):
            (self.jbroot / link).unlink()
        (self.jbroot / "Applications/iCleaner.app/iCleaner.roothidepatch").unlink()
        os.symlink(
            "/usr/lib/DynamicPatches/AutoPatches.dylib",
            self.jbroot / "Applications/iCleaner.app/iCleaner.roothidepatch",
        )
        sh_dst = self.jbroot / "usr/libexec/liter8/roothide-fixlinks"
        sh_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXLINKS_SH, sh_dst)
        sh_dst.chmod(0o755)
        r_sh = subprocess.run(["/bin/sh", str(sh_dst)], capture_output=True, text=True)
        self.assertEqual(r_sh.returncode, 0, r_sh.stderr)
        r_chk = subprocess.run(
            ["python3", str(FIXLINKS_PY), "--check", str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_chk.returncode, 0, f"{r_chk.stdout}\n{r_chk.stderr}")

    def test_tweaksign_roothide_signs_dynamic_patches_and_roothidepatch(self):
        stub_bin = self.tmp / "stub-bin"
        stub_bin.mkdir(parents=True, exist_ok=True)
        ldid_path = stub_bin / "ldid"
        ldid_path.write_text(STUB_LDID, encoding="utf-8")
        ldid_path.chmod(0o755)
        ldid_log = self.tmp / "ldid-dp.log"
        env_with_stub = {
            "PATH": f"{stub_bin}:/usr/bin:/bin",
            "STUB_LDID_LOG": str(ldid_log),
        }

        ts = self.jbroot / "usr/libexec/liter8/tweaksign"
        ts.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(TWEAKSIGN_SH, ts)
        ts.chmod(0o755)

        rh_patch = self.jbroot / "usr/lib/roothidepatch.dylib"
        auto_patch = self.jbroot / "usr/lib/DynamicPatches/AutoPatches.dylib"
        already_patch = self.jbroot / "usr/lib/DynamicPatches/Already.dylib"
        link_patch = self.jbroot / "usr/lib/DynamicPatches/Link.dylib"
        write_synthetic_macho(rh_patch)
        write_synthetic_macho(auto_patch)
        write_synthetic_macho(already_patch)
        os.symlink("AutoPatches.dylib", link_patch)

        set_stub_macho_metadata(
            rh_patch,
            flags="flags=0x0(none)",
            ident="roothidepatch.dylib",
            ents="<plist><dict><key>rhp</key><true/></dict></plist>",
        )
        set_stub_macho_metadata(
            auto_patch,
            flags="flags=0x0(none)",
            ident="AutoPatches.dylib",
            ents="<plist><dict><key>auto</key><true/></dict></plist>",
        )
        auto_patch.chmod(0o755)
        set_stub_macho_metadata(
            already_patch,
            flags="flags=0x2(adhoc)",
            ident="Already.dylib",
        )

        # --list reports unsigned roothidepatch.dylib + AutoPatches.dylib only
        lst = subprocess.run([str(ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(lst.returncode, 0, lst.stderr)
        listed = lst.stdout.splitlines()
        self.assertIn("usr/lib/roothidepatch.dylib", listed)
        self.assertIn("usr/lib/DynamicPatches/AutoPatches.dylib", listed)
        self.assertFalse(any("Already.dylib" in line for line in listed), listed)
        self.assertFalse(any("Link.dylib" in line for line in listed), listed)

        # Apply signing and verify metadata, mode, symlink, and idempotency
        ldid_log.write_text("", encoding="utf-8")
        sign = subprocess.run([str(ts)], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(sign.returncode, 0, sign.stderr)
        for target, exp_ident, exp_ent in (
            (rh_patch, "roothidepatch.dylib", "<key>rhp</key>"),
            (auto_patch, "AutoPatches.dylib", "<key>auto</key>"),
        ):
            flags, ident, ents = get_stub_macho_metadata(target)
            self.assertEqual(flags, "flags=0x2(adhoc)", f"{target}: {flags}")
            self.assertEqual(ident, exp_ident)
            self.assertIn(exp_ent, ents)
        self.assertEqual(stat.S_IMODE(auto_patch.stat().st_mode), 0o755)
        self.assertTrue(link_patch.is_symlink())
        log_text = ldid_log.read_text(encoding="utf-8")
        self.assertNotIn(f"S:{already_patch}", log_text)
        self.assertNotIn(f"S:{link_patch}", log_text)

        lst2 = subprocess.run([str(ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(lst2.returncode, 0)
        self.assertEqual(lst2.stdout.strip(), "")

        # Negative: symlinked DynamicPatches directory must not be traversed
        ext_dir = self.tmp / "ext-dp"
        ext_dylib = ext_dir / "Outside.dylib"
        write_synthetic_macho(ext_dylib)
        set_stub_macho_metadata(ext_dylib, flags="flags=0x0(none)", ident="Outside.dylib")
        shutil.rmtree(self.jbroot / "usr/lib/DynamicPatches")
        os.symlink(ext_dir, self.jbroot / "usr/lib/DynamicPatches")
        lst_sym = subprocess.run([str(ts), "--list"], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(lst_sym.returncode, 0, lst_sym.stderr)
        self.assertNotIn("Outside.dylib", lst_sym.stdout)
        sign_sym = subprocess.run([str(ts)], env=env_with_stub, capture_output=True, text=True)
        self.assertEqual(sign_sym.returncode, 0, sign_sym.stderr)
        self.assertEqual(get_stub_macho_metadata(ext_dylib)[0], "flags=0x0(none)")

        # Rootless mode must not scan DynamicPatches or roothidepatch.dylib
        trace = subprocess.run(
            ["/bin/sh", "-x", str(TWEAKSIGN_SH), "--list"],
            env=env_with_stub,
            capture_output=True,
            text=True,
        )
        self.assertEqual(trace.returncode, 0, trace.stderr)
        self.assertNotIn("DynamicPatches", trace.stderr)
        self.assertNotIn("roothidepatch.dylib", trace.stderr)

    def test_hooks_find_their_own_tools_with_a_minimal_path(self):
        """The boot job and dpkg can hand the hooks a PATH with no jbroot bin
        dirs. Both must still resolve dirname from the system dirs they add
        themselves, and tweaksign must fall back to <jbroot>/usr/bin for ldid
        instead of reporting that nothing was re-signed."""
        stub_bin = self.tmp / "jb-stub-bin"
        stub_bin.mkdir()
        stub_ldid = stub_bin / "ldid"
        stub_ldid.write_text(STUB_LDID, encoding="utf-8")
        stub_ldid.chmod(0o755)
        ldid_log = self.tmp / "minimal-ldid.log"

        # ldid lives only in the jbroot, exactly as on device.
        jb_ldid = self.jbroot / "usr/bin/ldid"
        jb_ldid.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(stub_ldid, jb_ldid)
        jb_ldid.chmod(0o755)

        tweak = self.jbroot / "usr/lib/TweakInject/needs.dylib"
        write_synthetic_macho(tweak)
        set_stub_macho_metadata(tweak, flags="flags=0x0(none)", ident="com.example.needs")

        ts = self.jbroot / "usr/libexec/liter8/tweaksign"
        ts.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(TWEAKSIGN_SH, ts)
        ts.chmod(0o755)

        # Bare PATH: no jbroot dirs, no dirname (as on iOS, where it ships only
        # in the bootstrap), and only the tools the hooks are allowed to need.
        minimal = self.tmp / "minimal-bin"
        minimal.mkdir()
        for tool in ("readlink", "find", "ln", "od", "rm", "tr", "sed", "grep",
                     "ls", "cp", "mv", "chmod", "cat", "sh", "uname", "basename"):
            src_tool = shutil.which(tool, path="/usr/bin:/bin")
            if src_tool:
                os.symlink(src_tool, minimal / tool)
        self.assertFalse(shutil.which("dirname", path=str(minimal)))
        bare_env = {"PATH": str(minimal), "STUB_LDID_LOG": str(ldid_log)}

        lst = subprocess.run([str(ts), "--list"], env=bare_env, capture_output=True, text=True)
        self.assertEqual(lst.returncode, 0, lst.stderr)
        self.assertIn("needs.dylib", lst.stdout)
        self.assertNotIn("dirname: command not found", lst.stderr)

        sign = subprocess.run([str(ts)], env=bare_env, capture_output=True, text=True)
        self.assertEqual(sign.returncode, 0, sign.stderr)
        self.assertNotIn("ldid not found", sign.stderr)
        self.assertEqual(get_stub_macho_metadata(tweak)[0], "flags=0x2(adhoc)")

        # roothide-fixlinks resolves its own install root from $0 under the same PATH.
        self._populate_sample_tree(self.jbroot)
        hook = self.jbroot / "usr/libexec/liter8/roothide-fixlinks"
        shutil.copy2(FIXLINKS_SH, hook)
        hook.chmod(0o755)
        fx = subprocess.run([str(hook)], env=bare_env, capture_output=True, text=True)
        self.assertEqual(fx.returncode, 0, f"{fx.stdout}\n{fx.stderr}")
        self.assertNotIn("command not found", fx.stderr)
        self.assertNotIn("must be invoked from", fx.stderr)

    def test_tweaksign_missing_ldid_is_loud_and_keeps_exit_contract(self):
        """A skipped signing run must not read like success: explicit warning,
        exit 0 for the dpkg hook, exit 2 for --list."""
        ts = self.jbroot / "usr/libexec/liter8/tweaksign"
        ts.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(TWEAKSIGN_SH, ts)
        ts.chmod(0o755)
        write_synthetic_macho(self.jbroot / "usr/lib/TweakInject/x.dylib")
        empty_bin = self.tmp / "empty-bin"
        empty_bin.mkdir()
        env_no_ldid = {"PATH": f"{empty_bin}:/usr/bin:/bin"}

        norm = subprocess.run([str(ts)], env=env_no_ldid, capture_output=True, text=True)
        self.assertEqual(norm.returncode, 0, norm.stderr)
        self.assertIn("WARNING", norm.stderr)
        self.assertIn("NOTHING was checked or re-signed", norm.stderr)

        lst = subprocess.run([str(ts), "--list"], env=env_no_ldid, capture_output=True, text=True)
        self.assertEqual(lst.returncode, 2, lst.stderr)
        self.assertIn("WARNING", lst.stderr)

    def test_fixlinks_py_only_dir_scoped_mode_and_idempotency(self):
        self._populate_sample_tree(self.jbroot)
        # Add an extra empty custom dir to prove --only-dir creates .jbroot in the scoped dir itself.
        custom_empty = self.jbroot / "usr/lib/CustomScoped"
        custom_empty.mkdir(parents=True)
        # Add an internal absolute symlink inside usr/lib/ellekit pointing to another dir in jbroot.
        os.symlink(
            "/usr/lib/libellekit.dylib",
            self.jbroot / "usr/lib/ellekit/libellekit_link.dylib",
        )
        # Add an untouched sibling with an unconverted absolute symlink and missing .jbroot.
        os.symlink(
            "/usr/lib/libellekit.dylib",
            self.jbroot / "Library/PreferenceBundles/Foo.bundle/sibling_abs.dylib",
        )

        # Pre-fix scoped --check fails only for defects in the scoped subdirs.
        pre = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                "usr/lib/ellekit",
                "--only-dir",
                "usr/lib/CustomScoped",
                "--check",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(pre.returncode, 0)
        self.assertIn("usr/lib/ellekit/libellekit_link.dylib", pre.stderr)
        self.assertNotIn("sibling_abs.dylib", pre.stderr)

        # Scoped fix touches only root/.jbroot, usr/lib/ellekit, and usr/lib/CustomScoped.
        fix1 = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                "usr/lib/ellekit",
                "--only-dir",
                "usr/lib/CustomScoped",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix1.returncode, 0, fix1.stderr)
        self.assertEqual(os.readlink(self.jbroot / ".jbroot"), ".")
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/ellekit/.jbroot"), "../../../.jbroot"
        )
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/CustomScoped/.jbroot"), "../../../.jbroot"
        )
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/ellekit/libellekit_link.dylib"),
            "../libellekit.dylib",
        )

        # Sibling dirs outside --only-dir MUST remain completely untouched.
        self.assertFalse((self.jbroot / "usr/lib/TweakInject/.jbroot").exists())
        self.assertFalse((self.jbroot / "usr/bin/.jbroot").exists())
        self.assertFalse((self.jbroot / "bin/.jbroot").exists())
        self.assertFalse(
            (self.jbroot / "Library/PreferenceBundles/Foo.bundle/.jbroot").exists()
        )
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakLoader.dylib"),
            "/usr/lib/ellekit/libinjector.dylib",
        )
        self.assertEqual(
            os.readlink(
                self.jbroot / "Library/PreferenceBundles/Foo.bundle/sibling_abs.dylib"
            ),
            "/usr/lib/libellekit.dylib",
        )

        # Scoped --check now passes while full-tree --check still catches untouched siblings.
        chk_scoped = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                "usr/lib/ellekit",
                "--only-dir",
                "usr/lib/CustomScoped",
                "--check",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(chk_scoped.returncode, 0, chk_scoped.stderr)

        chk_full = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(chk_full.returncode, 0)
        self.assertIn("TweakLoader.dylib", chk_full.stderr)

        # Repeat scoped run is strictly idempotent: 0 conversions, 0 .jbroot writes.
        fix2 = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                "usr/lib/ellekit",
                "--only-dir",
                "usr/lib/CustomScoped",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix2.returncode, 0, fix2.stderr)
        self.assertIn("0 symlink(s) converted, 0 .jbroot link(s) written", fix2.stdout)

        # Scoped fix on nested parent dir creates .jbroot in Mach-O child bundles too.
        fix_pref = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                "Library/PreferenceBundles",
                "--only-dir",
                "Library/PreferenceBundles/Foo.bundle",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix_pref.returncode, 0, fix_pref.stderr)
        self.assertEqual(
            os.readlink(self.jbroot / "Library/PreferenceBundles/.jbroot"),
            "../../.jbroot",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "Library/PreferenceBundles/Foo.bundle/.jbroot"),
            "../../../.jbroot",
        )
        self.assertEqual(
            os.readlink(
                self.jbroot / "Library/PreferenceBundles/Foo.bundle/sibling_abs.dylib"
            ),
            "../../../usr/lib/libellekit.dylib",
        )

        # Full-tree default still fixes everything remaining.
        fix_full = subprocess.run(
            ["python3", str(FIXLINKS_PY), str(self.jbroot)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fix_full.returncode, 0, fix_full.stderr)
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakLoader.dylib"),
            "ellekit/libinjector.dylib",
        )
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/TweakInject/.jbroot"),
            "../../../.jbroot",
        )

    def test_fixlinks_py_only_dir_rejects_unsafe_and_missing_paths(self):
        outside = self.tmp / "outside_dir"
        outside.mkdir()
        (self.jbroot / "usr/lib/ellekit").mkdir(parents=True)
        os.symlink(outside, self.jbroot / "usr/lib/escape_dir")
        (self.jbroot / "usr/lib/regular.dylib").write_bytes(b"\xfe\xed\xfa\xcf" + b"\x00" * 16)
        (self.jbroot / "var/jb/usr/lib").mkdir(parents=True)
        foreign_path = "/private/var/containers/Bundle/Application/.jbroot-1000000000000010/usr/lib"

        cases = [
            ("", "invalid empty"),
            ("usr/lib/../../outside_dir", "'..' traversal"),
            ("../outside_dir", "'..' traversal"),
            ("/etc", "escapes jbroot"),
            (str(outside), "escapes jbroot"),
            ("/var/jb/usr/lib", "forbidden /var/jb"),
            ("/private/var/jb/usr/lib", "forbidden /var/jb"),
            ("var/jb/usr/lib", "forbidden /var/jb"),
            (foreign_path, "foreign .jbroot"),
            ("usr/lib/escape_dir", "must not be a symlink"),
            ("usr/lib/regular.dylib", "not a directory"),
            ("usr/lib/does_not_exist", "missing --only-dir"),
        ]
        for bad_dir, expected_msg in cases:
            for extra in ([], ["--check"]):
                res = subprocess.run(
                    [
                        "python3",
                        str(FIXLINKS_PY),
                        str(self.jbroot),
                        "--only-dir",
                        bad_dir,
                        *extra,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"expected --only-dir {bad_dir!r} (extra={extra}) to fail",
                )
                self.assertIn(expected_msg, res.stderr, f"bad_dir={bad_dir!r}: {res.stderr}")

        # Symlink inside scoped dir pointing outside (4 levels up from usr/lib/ellekit/) must still fail closed.
        os.symlink("../../../../outside_dir", self.jbroot / "usr/lib/ellekit/bad_escape")
        sym_res = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                "usr/lib/ellekit",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(sym_res.returncode, 0)
        self.assertIn("escapes jbroot", sym_res.stderr)
        (self.jbroot / "usr/lib/ellekit/bad_escape").unlink()

        # Absolute path strictly inside this jbroot is accepted and normalized.
        abs_in = subprocess.run(
            [
                "python3",
                str(FIXLINKS_PY),
                str(self.jbroot),
                "--only-dir",
                str(self.jbroot / "usr/lib/ellekit"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(abs_in.returncode, 0, abs_in.stderr)
        self.assertEqual(
            os.readlink(self.jbroot / "usr/lib/ellekit/.jbroot"), "../../../.jbroot"
        )

        # Direct API: empty only_dirs=[] fails closed instead of silently scanning nothing.
        import importlib.util

        spec = importlib.util.spec_from_file_location("roothide_fixlinks", FIXLINKS_PY)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        ok_empty, issues_empty, _ = mod.fix_or_check_jbroot(str(self.jbroot), only_dirs=[])
        self.assertFalse(ok_empty)
        self.assertTrue(any("at least one subdirectory" in msg for msg in issues_empty))


if __name__ == "__main__":
    unittest.main()
