#!/usr/bin/env python3
"""Standard-library behavioral and regression tests for Findings 3 and 4.

Exercises device/install_dropbear.sh, device/fetch_payloads.sh, and
device/sshrd_provision.sh against temporary directories and fake SSH/SCP/host
tool shims. Never accesses a real device, sudo, mount, or the network.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DEVICE_SRC = REPO_ROOT / "device"

sys.path.insert(0, str(DEVICE_SRC))
from add_ddi_services import CACHE_KEY as DDI_CACHE_KEY, DDI_SERVICES_JOB  # noqa: E402
from add_jbboot import CACHE_KEY as JBBOOT_CACHE_KEY, JBBOOT_JOB  # noqa: E402
from patch_launchd_cache import CACHE_KEY as DROPBEAR_CACHE_KEY, DROPBEAR_JOB  # noqa: E402
from patch_watchdogd_job import (  # noqa: E402
    CACHE_KEY as WATCHDOGD_CACHE_KEY,
    REMOVED_POLICY as WATCHDOGD_REMOVED_POLICY,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot_dir(root: Path) -> dict[str, tuple[str, int, str]]:
    """Capture file types, modes, and SHA-256 digests under root."""
    snap: dict[str, tuple[str, int, str]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in dirnames + filenames:
            p = base / name
            rel = str(p.relative_to(root))
            st = os.lstat(p)
            if os.path.islink(p):
                snap[rel] = ("L", st.st_mode, os.readlink(p))
            elif os.path.isdir(p):
                snap[rel] = ("D", st.st_mode, "")
            else:
                snap[rel] = ("F", st.st_mode, sha256_bytes(p.read_bytes()))
    return snap


def build_stock_launchd_plist(extra_daemons: int = 2) -> bytes:
    """Return a minimal valid binary launchd service cache plist."""
    daemons = {
        "/System/Library/LaunchDaemons/com.apple.logd.plist": {
            "Label": "com.apple.logd",
        },
        WATCHDOGD_CACHE_KEY: {
            "Label": "com.apple.watchdogd",
            "ProgramArguments": ["/usr/libexec/watchdogd"],
            "MachServices": {
                "com.apple.unblock": True,
                "com.apple.watchdogd.optin.registration": True,
            },
            "_PanicOnCrash": dict(WATCHDOGD_REMOVED_POLICY["_PanicOnCrash"]),
            "KeepAlive": dict(WATCHDOGD_REMOVED_POLICY["KeepAlive"]),
            "LaunchEvents": dict(WATCHDOGD_REMOVED_POLICY["LaunchEvents"]),
        },
    }
    for index in range(extra_daemons):
        daemons[f"/System/Library/LaunchDaemons/com.apple.fixture{index}.plist"] = {
            "Label": f"com.apple.fixture{index}",
        }
    document = {
        "VersionNumber": 7,
        "AppExtensions": {},
        "SystemLibraryTreeState": {},
        "LaunchDaemons": daemons,
    }
    return plistlib.dumps(document, fmt=plistlib.FMT_BINARY)


def build_patched_launchd_plist(stock_bytes: bytes) -> bytes:
    """Apply the reviewed cache mutations to a stock plist in memory."""
    doc = plistlib.loads(stock_bytes)
    ld = doc["LaunchDaemons"]
    ld[DROPBEAR_CACHE_KEY] = dict(DROPBEAR_JOB)
    ld[JBBOOT_CACHE_KEY] = dict(JBBOOT_JOB)
    ld[DDI_CACHE_KEY] = dict(DDI_SERVICES_JOB)
    watchdogd = ld[WATCHDOGD_CACHE_KEY]
    for key in WATCHDOGD_REMOVED_POLICY:
        watchdogd.pop(key, None)
    return plistlib.dumps(doc, fmt=plistlib.FMT_BINARY)


def build_synthetic_ssh_tarball(destination: Path) -> dict[str, bytes]:
    """Create a tiny ssh.tar.gz containing the files install_dropbear expects."""
    members: dict[str, bytes] = {
        "usr/local/bin/dropbear": b"#!/bin/sh\nexit 0\n",
        "usr/local/bin/dropbearkey": (
            b"#!/bin/sh\n"
            b"key_file=''\n"
            b"while [ $# -gt 0 ]; do\n"
            b"  case \"$1\" in\n"
            b"    -f) key_file=\"$2\"; shift 2 ;;\n"
            b"    *) shift ;;\n"
            b"  esac\n"
            b"done\n"
            b"printf 'synthetic-host-key\\n' > \"$key_file\"\n"
        ),
        "bin/sh": b"#!/bin/sh\nexit 0\n",
        "bin/ls": b"#!/bin/sh\nexit 0\n",
        "bin/cat": b"#!/bin/sh\nexit 0\n",
        "usr/libexec/sftp-server": b"#!/bin/sh\nexit 0\n",
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for relpath, content in members.items():
            info = tarfile.TarInfo(name=relpath)
            info.size = len(content)
            info.mode = 0o755
            archive.addfile(info, io.BytesIO(content))
    destination.write_bytes(buffer.getvalue())
    return members


FAKE_SSH_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_DEV_ROOT"])
log_path = Path(os.environ["FAKE_DEV_LOG"])
fake_sbin = os.environ["FAKE_SBIN"]
fake_ssh_bin = os.environ["FAKE_SSH_BIN"]
mounts_file = dev_root / "mounts.json"


def snapshot_tree(root: Path) -> dict[str, tuple[str, int, str]]:
    snap: dict[str, tuple[str, int, str]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in dirnames + filenames:
            p = base / name
            rel = str(p.relative_to(root))
            st = os.lstat(p)
            if os.path.islink(p):
                snap[rel] = ("L", st.st_mode, os.readlink(p))
            elif os.path.isdir(p):
                snap[rel] = ("D", st.st_mode, "")
            else:
                snap[rel] = ("F", st.st_mode, hashlib.sha256(p.read_bytes()).hexdigest())
    return snap


import hashlib

args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("-o", "-p", "-i", "-l", "-F", "-c"):
        i += 2
    elif args[i].startswith("-"):
        i += 1
    else:
        break

if i >= len(args):
    sys.exit(255)
# skip destination (e.g. root@localhost)
cmd_parts = args[i + 1 :]
raw_cmd = " ".join(cmd_parts)
logged_cmd = raw_cmd[len("umask 022; ") :] if raw_cmd.startswith("umask 022; ") else raw_cmd

with log_path.open("a", encoding="utf-8") as logf:
    logf.write(json.dumps({"kind": "ssh", "cmd": logged_cmd}) + "\n")

before_mounts = json.loads(mounts_file.read_text(encoding="utf-8"))
ro_before = {
    mnt: snapshot_tree(dev_root / "vols" / Path(info["device"]).name)
    for mnt, info in before_mounts.items()
    if mnt in ("/mnt1", "/mnt2") and not info.get("rw", False)
}

cmd = raw_cmd
cmd = cmd.replace("/sbin/mount_apfs", f"{fake_sbin}/mount_apfs")
cmd = cmd.replace("/sbin/mount", f"{fake_sbin}/mount")
cmd = cmd.replace("/sbin/umount", f"{fake_sbin}/umount")
cmd = cmd.replace("/usr/sbin/ioreg", f"{fake_sbin}/ioreg")
cmd = cmd.replace("/usr/sbin/chown", f"{fake_sbin}/chown")
mnt_dir = str(dev_root / "mnt")
cmd = re.sub(
    r"(?<!on )(?<!' )(/mnt[126])(?=/|\s|'|$|\")",
    lambda m: f"{mnt_dir}/{m.group(1)[1:]}",
    cmd,
)

env = os.environ.copy()
env["PATH"] = f"{fake_ssh_bin}:{env.get('PATH', '')}"
stdin_data = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
proc = subprocess.run(["/bin/sh", "-c", cmd], input=stdin_data, env=env)

after_mounts = json.loads(mounts_file.read_text(encoding="utf-8"))
for mnt, before_snap in ro_before.items():
    still_ro = mnt in after_mounts and not after_mounts[mnt].get("rw", False)
    if still_ro:
        dev_name = Path(after_mounts[mnt]["device"]).name
        after_snap = snapshot_tree(dev_root / "vols" / dev_name)
        if after_snap != before_snap:
            sys.stderr.write(f"Read-only file system violation on {mnt} during: {logged_cmd}\n")
            sys.exit(1)

sys.exit(proc.returncode)
"""

FAKE_SCP_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import shutil
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_DEV_ROOT"])
log_path = Path(os.environ["FAKE_DEV_LOG"])
mounts_file = dev_root / "mounts.json"

args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("-o", "-P", "-i", "-F", "-c"):
        i += 2
    elif args[i].startswith("-"):
        i += 1
    else:
        break

if len(args) - i < 2:
    sys.exit(1)

src = Path(args[i])
dst_arg = args[i + 1]
with log_path.open("a", encoding="utf-8") as logf:
    logf.write(json.dumps({"kind": "scp", "src": str(src), "dst": dst_arg}) + "\n")

if ":" not in dst_arg:
    sys.exit(1)
_, remote_path = dst_arg.split(":", 1)

mounts = json.loads(mounts_file.read_text(encoding="utf-8"))
matched_mnt = None
for mnt in ("/mnt1", "/mnt2", "/mnt6"):
    if remote_path == mnt or remote_path.startswith(mnt + "/"):
        matched_mnt = mnt
        break

if matched_mnt is None or matched_mnt not in mounts:
    sys.stderr.write(f"scp: {remote_path}: No such file or directory\n")
    sys.exit(1)
if not mounts[matched_mnt].get("rw", False):
    sys.stderr.write(f"scp: {remote_path}: Read-only file system\n")
    sys.exit(1)

rel = remote_path[len(matched_mnt) :].lstrip("/")
vol_name = Path(mounts[matched_mnt]["device"]).name
target = dev_root / "vols" / vol_name / rel
target.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(src, target)
sys.exit(0)
"""

FAKE_MOUNT_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_DEV_ROOT"])
log_path = Path(os.environ["FAKE_DEV_LOG"])
mounts_file = dev_root / "mounts.json"
args = sys.argv[1:]

with log_path.open("a", encoding="utf-8") as logf:
    logf.write(json.dumps({"kind": "mount", "args": args}) + "\n")

mounts = json.loads(mounts_file.read_text(encoding="utf-8"))
if not args:
    print("md0 on / (hfs, local, read-only)")
    for mnt in sorted(mounts):
        info = mounts[mnt]
        opts = "apfs, local" if info.get("rw", False) else "apfs, local, read-only"
        print(f"{info['device']} on {mnt} ({opts})")
    sys.exit(0)

if args == ["-u", "-o", "rw", "/dev/disk1s1"] or args == ["-u", "-o", "rw", "/dev/disk1s2"]:
    dev = args[3]
    for mnt, info in mounts.items():
        if info["device"] == dev:
            info["rw"] = True
            mounts_file.write_text(json.dumps(mounts), encoding="utf-8")
            sys.exit(0)
    sys.exit(1)

sys.exit(1)
"""

FAKE_MOUNT_APFS_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import shutil
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_DEV_ROOT"])
log_path = Path(os.environ["FAKE_DEV_LOG"])
mounts_file = dev_root / "mounts.json"
args = sys.argv[1:]
mnt_prefix = str(dev_root / "mnt") + "/"
logged_args = [
    "/" + Path(a).name if a.startswith(mnt_prefix) else a
    for a in args
]

with log_path.open("a", encoding="utf-8") as logf:
    logf.write(json.dumps({"kind": "mount_apfs", "args": logged_args}) + "\n")

rdonly = False
positional = []
i = 0
while i < len(args):
    if args[i] == "-o" and i + 1 < len(args):
        if "rdonly" in args[i + 1].split(","):
            rdonly = True
        i += 2
    else:
        positional.append(args[i])
        i += 1

if len(positional) != 2:
    sys.exit(1)

dev, mnt_arg = positional
mnt = "/" + Path(mnt_arg).name
vol_dir = dev_root / "vols" / Path(dev).name
if not vol_dir.is_dir():
    sys.exit(1)

mnt_link = dev_root / "mnt" / mnt.lstrip("/")
if mnt_link.is_symlink():
    mnt_link.unlink()
elif mnt_link.is_dir():
    shutil.rmtree(mnt_link)
mnt_link.symlink_to(vol_dir)

mounts = json.loads(mounts_file.read_text(encoding="utf-8"))
mounts[mnt] = {"device": dev, "rw": not rdonly}
mounts_file.write_text(json.dumps(mounts), encoding="utf-8")
sys.exit(0)
"""

FAKE_UMOUNT_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_DEV_ROOT"])
log_path = Path(os.environ["FAKE_DEV_LOG"])
mounts_file = dev_root / "mounts.json"
args = sys.argv[1:]
mnt_prefix = str(dev_root / "mnt") + "/"
logged_args = [
    "/" + Path(a).name if a.startswith(mnt_prefix) else a
    for a in args
]

with log_path.open("a", encoding="utf-8") as logf:
    logf.write(json.dumps({"kind": "umount", "args": logged_args}) + "\n")

if not args:
    sys.exit(1)
mnt = "/" + Path(args[-1]).name
mounts = json.loads(mounts_file.read_text(encoding="utf-8"))
mounts.pop(mnt, None)
mounts_file.write_text(json.dumps(mounts), encoding="utf-8")

mnt_link = dev_root / "mnt" / mnt.lstrip("/")
if mnt_link.is_symlink():
    mnt_link.unlink()
mnt_link.mkdir(parents=True, exist_ok=True)
sys.exit(0)
"""

FAKE_IOREG_SCRIPT = r"""#!/bin/sh
data_bsd="${FAKE_DATA_BSD:-disk1s2}"
preboot_bsd="${FAKE_PREBOOT_BSD:-disk1s6}"
cat <<EOF
+-o System@1 <class AppleAPFSVolume, id 0x1>
  "Role" = ("System")
  "BSD Name" = "disk1s1"
+-o Data@2 <class AppleAPFSVolume, id 0x2>
  "Role" = ("Data")
  "BSD Name" = "$data_bsd"
+-o Preboot@6 <class AppleAPFSVolume, id 0x6>
  "Role" = ("Preboot")
  "BSD Name" = "$preboot_bsd"
EOF
"""

FAKE_LS_SCRIPT = r"""#!/usr/bin/env python3
import subprocess
import sys

args = sys.argv[1:]
proc = subprocess.run(["/bin/ls", *args], capture_output=True, text=True)
if proc.stderr:
    sys.stderr.write(proc.stderr)
if proc.returncode != 0:
    sys.exit(proc.returncode)

has_numeric = any(a.startswith("-") and "n" in a[1:] for a in args)
if not has_numeric:
    sys.stdout.write(proc.stdout)
    sys.exit(0)

out_lines = []
for line in proc.stdout.splitlines(keepends=True):
    parts = line.split(None, 4)
    if len(parts) >= 5 and parts[2].isdigit():
        idx = line.find(parts[2], len(parts[0]) + len(parts[1]))
        line = line[:idx] + "0" + line[idx + len(parts[2]) :]
    out_lines.append(line)
sys.stdout.write("".join(out_lines))
"""

FAKE_CP_SCRIPT = r"""#!/bin/sh
if [ -n "${FAKE_FAIL_CP_SUFFIX:-}" ]; then
    last=""
    for arg in "$@"; do last="$arg"; done
    case "$last" in
        *"$FAKE_FAIL_CP_SUFFIX")
            echo "cp: synthetic failure writing $last" >&2
            exit 1
            ;;
    esac
fi
exec /bin/cp "$@"
"""

FAKE_SYNC_SCRIPT = r"""#!/bin/sh
printf '{"kind": "sync", "args": []}\n' >> "$FAKE_DEV_LOG"
exit 0
"""

FAKE_TIMEOUT_SCRIPT = r"""#!/bin/sh
shift || exit 2
exec "$@"
"""

FAKE_CODESIGN_SCRIPT = r"""#!/bin/sh
for arg in "$@"; do
    case "$arg" in
        -d|-dv)
            echo "Identifier=com.apple.purplebuddy"
            echo "flags=0x2(adhoc)"
            exit 0
            ;;
    esac
done
exit 0
"""

FAKE_LDID_SCRIPT = r"""#!/bin/sh
for arg in "$@"; do
    case "$arg" in
        -v)
            echo "Link Identity Editor"
            exit 1
            ;;
        -e)
            last=""
            for a in "$@"; do last="$a"; done
            case "$last" in
                *Setup*)
                    echo '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>'
                    ;;
            esac
            exit 0
            ;;
    esac
done
exit 0
"""

FAKE_GTAR_SCRIPT = r"""#!/bin/sh
echo "tar (GNU tar) 1.35"
exit 0
"""

FAKE_LIPO_SCRIPT = r"""#!/bin/sh
echo "arm64 arm64e"
exit 0
"""

FAKE_IPROXY_SCRIPT = r"""#!/bin/sh
exit 1
"""


def write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


class WorkspaceHarness:
    """Isolated copy of device/ scripts with fake SSH/host tools and device state."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.device_dir = root / "device"
        self.tools_dir = root / "tools"
        self.fake_bin = root / "fake_bin"
        self.fake_sbin = root / "fake_sbin"
        self.fake_ssh_bin = root / "fake_ssh_bin"
        self.dev_root = root / "dev_root"
        self.log_path = root / "device_log.jsonl"
        self.rootfs_dir = root / "rootfs"

        self.device_dir.mkdir(parents=True)
        self.tools_dir.mkdir(parents=True)
        self.fake_bin.mkdir(parents=True)
        self.fake_sbin.mkdir(parents=True)
        self.fake_ssh_bin.mkdir(parents=True)
        self.rootfs_dir.mkdir(parents=True)
        (self.dev_root / "mnt/mnt1").mkdir(parents=True)
        (self.dev_root / "mnt/mnt2").mkdir(parents=True)
        (self.dev_root / "mnt/mnt6").mkdir(parents=True)
        (self.dev_root / "vols/disk1s1").mkdir(parents=True)
        (self.dev_root / "vols/disk1s2").mkdir(parents=True)
        (self.dev_root / "vols/disk1s6").mkdir(parents=True)
        (self.dev_root / "mounts.json").write_text("{}", encoding="utf-8")
        self.log_path.write_text("", encoding="utf-8")

        # Copy the real scripts under test and the real cache/role Python helpers.
        for name in (
            "install_dropbear.sh",
            "fetch_payloads.sh",
            "sshrd_provision.sh",
            "askpass-sshpass",
            "apfs_role.py",
            "patch_launchd_cache.py",
            "add_jbboot.py",
            "add_ddi_services.py",
            "patch_watchdogd_job.py",
            "ellekit.pin",
        ):
            src = DEVICE_SRC / name
            dst = self.device_dir / name
            shutil.copy2(src, dst)
            if os.access(src, os.X_OK):
                dst.chmod(0o755)

        # Stub unrelated helpers called during sshrd_provision.sh verify.
        write_executable(
            self.device_dir / "patch_setup.py",
            "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n",
        )
        write_executable(
            self.device_dir / "userland_fixups.py",
            (
                "#!/usr/bin/env python3\n"
                "import shutil, sys\n"
                "if len(sys.argv) >= 6 and sys.argv[1] == 'binary':\n"
                "    shutil.copyfile(sys.argv[3], sys.argv[4])\n"
                "    open(sys.argv[5], 'w').write('[]\\n')\n"
                "sys.exit(0)\n"
            ),
        )
        write_executable(
            self.device_dir / "launchdhook/verify_diff.py",
            "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n",
        )

        # Host tool shims.
        write_executable(self.tools_dir / "ldid_macosx_arm64", FAKE_LDID_SCRIPT)
        write_executable(self.tools_dir / "gtar", FAKE_GTAR_SCRIPT)
        write_executable(self.fake_bin / "ssh", FAKE_SSH_SCRIPT)
        write_executable(self.fake_bin / "scp", FAKE_SCP_SCRIPT)
        write_executable(self.fake_bin / "timeout", FAKE_TIMEOUT_SCRIPT)
        write_executable(self.fake_bin / "codesign", FAKE_CODESIGN_SCRIPT)
        write_executable(self.fake_bin / "gtar", FAKE_GTAR_SCRIPT)
        write_executable(self.fake_bin / "lipo", FAKE_LIPO_SCRIPT)
        write_executable(self.fake_bin / "iproxy", FAKE_IPROXY_SCRIPT)

        # Remote SSHD tool shims.
        write_executable(self.fake_sbin / "mount", FAKE_MOUNT_SCRIPT)
        write_executable(self.fake_sbin / "mount_apfs", FAKE_MOUNT_APFS_SCRIPT)
        write_executable(self.fake_sbin / "umount", FAKE_UMOUNT_SCRIPT)
        write_executable(self.fake_sbin / "ioreg", FAKE_IOREG_SCRIPT)
        write_executable(self.fake_sbin / "chown", "#!/bin/sh\nexit 0\n")
        write_executable(self.fake_ssh_bin / "ls", FAKE_LS_SCRIPT)
        write_executable(self.fake_ssh_bin / "cp", FAKE_CP_SCRIPT)
        write_executable(self.fake_ssh_bin / "sync", FAKE_SYNC_SCRIPT)

        self.stock_cache = build_stock_launchd_plist()
        self.patched_cache = build_patched_launchd_plist(self.stock_cache)
        self.stock_cache_sha = sha256_bytes(self.stock_cache)
        self.stock_cache_daemons = len(plistlib.loads(self.stock_cache)["LaunchDaemons"])

        self.launchd_orig_bytes = b"synthetic-stock-launchd"
        self.launchd_sha = sha256_bytes(self.launchd_orig_bytes)

    def vol(self, disk: str) -> Path:
        return self.dev_root / "vols" / disk

    def set_mounts(self, mounts: dict[str, dict[str, object]]) -> None:
        for mnt in ("/mnt1", "/mnt2", "/mnt6"):
            mnt_link = self.dev_root / "mnt" / mnt.lstrip("/")
            if mnt_link.is_symlink():
                mnt_link.unlink()
            elif mnt_link.is_dir():
                shutil.rmtree(mnt_link)
            if mnt in mounts:
                vol_name = Path(str(mounts[mnt]["device"])).name
                mnt_link.symlink_to(self.vol(vol_name))
            else:
                mnt_link.mkdir(parents=True, exist_ok=True)
        (self.dev_root / "mounts.json").write_text(json.dumps(mounts), encoding="utf-8")

    def mounts(self) -> dict[str, dict[str, object]]:
        return json.loads((self.dev_root / "mounts.json").read_text(encoding="utf-8"))

    def clear_log(self) -> None:
        self.log_path.write_text("", encoding="utf-8")

    def log_entries(self) -> list[dict[str, object]]:
        entries = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return entries

    def base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "PATH": f"{self.fake_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(self.root),
            "TMPDIR": str(self.root / "tmp"),
            "FAKE_DEV_ROOT": str(self.dev_root),
            "FAKE_DEV_LOG": str(self.log_path),
            "FAKE_SBIN": str(self.fake_sbin),
            "FAKE_SSH_BIN": str(self.fake_ssh_bin),
            "IPSW_ROOT": str(self.rootfs_dir),
            "LITER8_SELF": "/usr/bin/true",
            "LITER8_LAUNCHD_SHA": self.launchd_sha,
            "LITER8_LAUNCHD_CACHE_SHA": self.stock_cache_sha,
            "LITER8_LAUNCHD_CACHE_DAEMONS": str(self.stock_cache_daemons),
            "LITER8_SETUP_METHODS": "5",
        }
        (self.root / "tmp").mkdir(exist_ok=True)
        if extra:
            env.update(extra)
        return env

    def populate_rootfs_cache(self, data: bytes | None = None) -> Path:
        p = self.rootfs_dir / "System/Library/xpc/launchd.plist"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(self.stock_cache if data is None else data)
        return p

    def populate_valid_device_for_provision(self, *, launchd_cache_bytes: bytes | None = None) -> None:
        """Populate host payload/ and device vols so sshrd_provision.sh verify passes."""
        sysvol = self.vol("disk1s1")
        datavol = self.vol("disk1s2")
        preboot = self.vol("disk1s6")

        payload = self.device_dir / "payload"
        payload.mkdir(parents=True, exist_ok=True)
        (self.device_dir / "ddiwatch").mkdir(parents=True, exist_ok=True)
        (self.device_dir / "boothelper").mkdir(parents=True, exist_ok=True)
        (self.device_dir / "reboot").mkdir(parents=True, exist_ok=True)

        # Preboot
        (preboot / "sep-firmware.img4").write_bytes(b"sep")

        # System apps & Sileo
        for app in ("Camera", "MobileSafari", "Calculator", "Maps", "Photos"):
            (sysvol / f"Applications/{app}.app").mkdir(parents=True, exist_ok=True)
        sileo = sysvol / "Applications/Sileo.app"
        sileo.mkdir(parents=True, exist_ok=True)
        gmr = sileo / "giveMeRoot"
        gmr.write_bytes(b"gmr")
        gmr.chmod(0o4755)
        (datavol / "jb").mkdir(parents=True, exist_ok=True)
        (datavol / "jb/.installed_usbl8r").write_bytes(b"")

        # Setup
        setup_dir = sysvol / "Applications/Setup.app"
        setup_dir.mkdir(parents=True, exist_ok=True)
        (setup_dir / "Setup").write_bytes(b"setup-patched")
        (setup_dir / "Setup.orig").write_bytes(b"setup-orig")

        # System /bin/sh
        (sysvol / "bin").mkdir(parents=True, exist_ok=True)
        sh_bin = sysvol / "bin/sh"
        sh_bin.write_bytes(b"#!/bin/sh\n")
        sh_bin.chmod(0o755)

        # Userland daemons
        daemons = {
            "coreauthd": sysvol / "System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd",
            "mobileactivationd": sysvol / "usr/libexec/mobileactivationd",
            "ctkd": sysvol / "System/Library/Frameworks/CryptoTokenKit.framework/ctkd",
            "lockdownd": sysvol / "usr/libexec/lockdownd",
            "remotepairingdeviced": sysvol / "usr/libexec/remotepairingdeviced",
            "wifid": sysvol / "usr/sbin/wifid",
            "CommCenter": sysvol / "System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
        }
        for path in daemons.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"daemon")
            path.with_name(path.name + ".orig").write_bytes(b"daemon")

        # System dylibs & markers
        (sysvol / "usr/lib").mkdir(parents=True, exist_ok=True)
        for name in (
            "l8pair.dylib",
            "l8remotepairing.dylib",
            "l8coreauth.dylib",
            "l8fdr.dylib",
            "l8wifi.dylib",
            "l8keychain.dylib",
            "l8trustd.dylib",
        ):
            data = f"dylib:{name}".encode()
            (payload / name).write_bytes(data)
            (sysvol / "usr/lib" / name).write_bytes(data)

        for marker in (
            sysvol / "usr/lib/.liter8-fdr-sik-bypass",
            sysvol / "usr/lib/.liter8-remotepairing-fallback",
            sysvol / "usr/lib/.liter8-wifi-credentials",
            sysvol / "usr/lib/.liter8-keychain",
            sysvol / "usr/lib/.liter8-trustd",
            datavol / "root/Library/Lockdown/.liter8-pairing-fallback",
        ):
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_bytes(b"")
            marker.chmod(0o644)

        (datavol / "root/Library/Lockdown/liter8_pairing_key.der").write_bytes(b"der")

        # securityd & trustd weak-load checks
        (sysvol / "usr/libexec").mkdir(parents=True, exist_ok=True)
        (sysvol / "usr/libexec/securityd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8keychain.dylib\x00"
        )
        (sysvol / "usr/libexec/trustd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8trustd.dylib\x00"
        )

        # passwd & keychain master
        (sysvol / "private/etc").mkdir(parents=True, exist_ok=True)
        (sysvol / "private/etc/passwd").write_text(
            "root:*:0:0:System Administrator:/var/root:/bin/sh\n"
            "_securityd:*:0:0:securityd:/var/empty:/usr/bin/false\n",
            encoding="utf-8",
        )
        (datavol / "Keychains").mkdir(parents=True, exist_ok=True)
        master = datavol / "Keychains/l8keychain.master"
        master.write_bytes(b"k" * 32)
        master.chmod(0o600)

        # ScreenTime, ticket, resolv.conf
        (datavol / "db/com.apple.xpc.launchd").mkdir(parents=True, exist_ok=True)
        (datavol / "db/com.apple.xpc.launchd/disabled.plist").write_bytes(b"disabled")
        (self.device_dir / "t8030_apticket.der").write_bytes(b"ticket")
        (sysvol / "private/etc/resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")

        # jbtools
        (sysvol / "usr/local/bin").mkdir(parents=True, exist_ok=True)
        (datavol / "jb/usr/bin").mkdir(parents=True, exist_ok=True)
        for p in (
            sysvol / "usr/local/bin/jbboot.sh",
            sysvol / "usr/local/bin/personaalloc",
            sysvol / "usr/local/bin/pfwatch",
            datavol / "jb/usr/bin/pfruntimeprobe",
        ):
            p.write_bytes(b"#!/bin/sh\n")
            p.chmod(0o755)

        ddiwatch = b"ddiwatch-bin"
        (self.device_dir / "ddiwatch/ddiwatch").write_bytes(ddiwatch)
        (sysvol / "usr/local/bin/ddiwatch").write_bytes(ddiwatch)

        l8boot = b"l8boot-bin"
        (self.device_dir / "boothelper/l8boot").write_bytes(l8boot)
        (sysvol / "usr/local/bin/l8boot").write_bytes(l8boot)

        l8reboot = b"l8reboot-bin"
        (self.device_dir / "reboot/l8reboot").write_bytes(l8reboot)
        dev_l8reboot = sysvol / "usr/local/bin/l8reboot"
        dev_l8reboot.write_bytes(l8reboot)
        dev_l8reboot.chmod(0o755)
        liter8_dir = datavol / "root/.liter8"
        liter8_dir.mkdir(parents=True, exist_ok=True)
        liter8_dir.chmod(0o700)
        l8reboot_pin = liter8_dir / "l8reboot.sha256"
        l8reboot_pin.write_text(sha256_bytes(l8reboot) + "\n", encoding="utf-8")
        l8reboot_pin.chmod(0o600)

        uicache = b"uicache-bin"
        (payload / "uicache").write_bytes(uicache)
        (datavol / "jb/usr/bin/uicache").write_bytes(uicache)

        # Injection
        (sysvol / "sbin").mkdir(parents=True, exist_ok=True)
        hooked_launchd = b"synthetic-hooked-launchd"
        (payload / "launchd.orig").write_bytes(self.launchd_orig_bytes)
        (payload / "launchd.hooked").write_bytes(hooked_launchd)
        (sysvol / "sbin/launchd").write_bytes(hooked_launchd)
        (sysvol / "sbin/launchd").chmod(0o755)
        (sysvol / "sbin/launchd.bak").write_bytes(self.launchd_orig_bytes)
        (sysvol / "sbin/launchd.bak").chmod(0o755)

        for name, dev_path in (
            ("lhook.dylib", sysvol / "usr/lib/lhook"),
            ("systemhook.dylib", sysvol / "usr/lib/systemhook.dylib"),
            ("sbextissue", sysvol / "usr/local/bin/sbextissue"),
            ("lhookctl", datavol / "jb/usr/bin/lhookctl"),
        ):
            blob = f"bin:{name}".encode()
            (payload / name).write_bytes(blob)
            dev_path.write_bytes(blob)
            dev_path.chmod(0o755)

        (datavol / "jb/etc").mkdir(parents=True, exist_ok=True)
        (datavol / "jb/etc/lhook.deny").write_text("launchd\n", encoding="utf-8")

        # launchd cache on device
        xpc = sysvol / "System/Library/xpc"
        xpc.mkdir(parents=True, exist_ok=True)
        (xpc / "launchd.plist").write_bytes(
            self.patched_cache if launchd_cache_bytes is None else launchd_cache_bytes
        )
        (xpc / "launchd.plist.sig").write_bytes(b"detached-sig")

    def run_script(
        self,
        script_name: str,
        args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.device_dir / script_name), *(args or [])],
            capture_output=True,
            text=True,
            env=self.base_env(extra_env),
            check=False,
        )


class Finding3CheckModeMountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="l8-f3-")
        self.addCleanup(tmp.cleanup)
        self.h = WorkspaceHarness(Path(tmp.name))

    def _prepare_dropbear_device(self, *, mounted_ro: bool) -> dict[str, bytes]:
        members = build_synthetic_ssh_tarball(self.h.device_dir / "ssh.tar.gz")
        sysvol = self.h.vol("disk1s1")
        datavol = self.h.vol("disk1s2")

        for rel, content in members.items():
            dst = sysvol / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(content)
            dst.chmod(0o755)

        keydir = datavol / "dropbear"
        keydir.mkdir(parents=True, exist_ok=True)
        keydir.chmod(0o700)
        for keyname in (
            "dropbear_rsa_host_key",
            "dropbear_ecdsa_host_key",
            "dropbear_dss_host_key",
        ):
            kf = keydir / keyname
            kf.write_bytes(b"key-material")
            kf.chmod(0o600)

        if mounted_ro:
            self.h.set_mounts({
                "/mnt1": {"device": "/dev/disk1s1", "rw": False},
                "/mnt2": {"device": "/dev/disk1s2", "rw": False},
            })
        else:
            self.h.set_mounts({})
        return members

    def test_install_dropbear_check_unmounted_mounts_only_rdonly_and_never_writes(self):
        self._prepare_dropbear_device(mounted_ro=False)
        before_sys = snapshot_dir(self.h.vol("disk1s1"))
        before_data = snapshot_dir(self.h.vol("disk1s2"))
        res = self.h.run_script("install_dropbear.sh", ["--check"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s1")), before_sys)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s2")), before_data)

        entries = self.h.log_entries()
        mount_apfs_calls = [e["args"] for e in entries if e["kind"] == "mount_apfs"]
        self.assertEqual(
            mount_apfs_calls,
            [
                ["-o", "rdonly", "/dev/disk1s1", "/mnt1"],
                ["-o", "rdonly", "/dev/disk1s2", "/mnt2"],
            ],
        )
        self.assertEqual([e for e in entries if e["kind"] in ("scp", "sync")], [])
        ssh_cmds = [e["cmd"] for e in entries if e["kind"] == "ssh"]
        for forbidden in ("mount -u -o rw", ".liter8-write-test", "mkdir", "dropbearkey -t", "chmod"):
            self.assertFalse(
                any(forbidden in cmd for cmd in ssh_cmds),
                f"unexpected {forbidden!r} in --check ssh log: {ssh_cmds}",
            )
        mounts = self.h.mounts()
        self.assertFalse(mounts["/mnt1"]["rw"])
        self.assertFalse(mounts["/mnt2"]["rw"])

    def test_install_dropbear_check_from_premounted_ro_runs_zero_mount_apfs(self):
        self._prepare_dropbear_device(mounted_ro=True)
        before_sys = snapshot_dir(self.h.vol("disk1s1"))
        before_data = snapshot_dir(self.h.vol("disk1s2"))
        res = self.h.run_script("install_dropbear.sh", ["--check"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s1")), before_sys)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s2")), before_data)

        entries = self.h.log_entries()
        self.assertEqual([e for e in entries if e["kind"] == "mount_apfs"], [])
        ssh_cmds = [e["cmd"] for e in entries if e["kind"] == "ssh"]
        self.assertFalse(any("mount -u -o rw" in cmd for cmd in ssh_cmds))
        self.assertEqual([e for e in entries if e["kind"] in ("scp", "sync")], [])

    def test_install_dropbear_non_check_recovers_from_ro_mounts(self):
        build_synthetic_ssh_tarball(self.h.device_dir / "ssh.tar.gz")
        self.h.set_mounts({
            "/mnt1": {"device": "/dev/disk1s1", "rw": False},
            "/mnt2": {"device": "/dev/disk1s2", "rw": False},
        })
        res = self.h.run_script("install_dropbear.sh")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        entries = self.h.log_entries()
        mount_rw_calls = [
            e["args"] for e in entries
            if e["kind"] == "mount" and e["args"][:3] == ["-u", "-o", "rw"]
        ]
        self.assertEqual(
            mount_rw_calls,
            [["-u", "-o", "rw", "/dev/disk1s1"], ["-u", "-o", "rw", "/dev/disk1s2"]],
        )
        ssh_cmds = [e["cmd"] for e in entries if e["kind"] == "ssh"]
        self.assertTrue(any(".liter8-write-test" in cmd for cmd in ssh_cmds))
        self.assertTrue(any("dropbearkey" in cmd for cmd in ssh_cmds))
        self.assertTrue(self.h.mounts()["/mnt1"]["rw"])
        self.assertTrue(self.h.mounts()["/mnt2"]["rw"])
        self.assertTrue((self.h.vol("disk1s2") / "dropbear/dropbear_rsa_host_key").is_file())

    def test_sshrd_provision_check_unmounted_mounts_rdonly_and_skips_writes_and_sync(self):
        self.h.populate_valid_device_for_provision()
        self.h.set_mounts({})
        before_sys = snapshot_dir(self.h.vol("disk1s1"))
        before_data = snapshot_dir(self.h.vol("disk1s2"))
        before_preboot = snapshot_dir(self.h.vol("disk1s6"))

        res = self.h.run_script("sshrd_provision.sh", ["--check"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s1")), before_sys)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s2")), before_data)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s6")), before_preboot)
        self.assertIn("System, Data and Preboot mounted (read-only)", res.stdout)
        self.assertIn("Data volume matches its APFS role", res.stdout)
        self.assertIn("done, safe to reboot", res.stdout)

        entries = self.h.log_entries()
        mount_apfs_calls = [e["args"] for e in entries if e["kind"] == "mount_apfs"]
        self.assertEqual(
            mount_apfs_calls,
            [
                ["-o", "rdonly", "/dev/disk1s6", "/mnt6"],
                ["-o", "rdonly", "/dev/disk1s1", "/mnt1"],
                ["-o", "rdonly", "/dev/disk1s2", "/mnt2"],
            ],
        )
        self.assertEqual([e for e in entries if e["kind"] == "sync"], [])
        ssh_cmds = [e["cmd"] for e in entries if e["kind"] == "ssh"]
        for forbidden in ("mount -u -o rw", ".wtest", "mkdir -p /mnt2/_provision", "sync"):
            self.assertFalse(
                any(forbidden in cmd for cmd in ssh_cmds),
                f"unexpected {forbidden!r} in --check ssh log",
            )
        mounts = self.h.mounts()
        self.assertFalse(mounts["/mnt1"]["rw"])
        self.assertFalse(mounts["/mnt2"]["rw"])
        self.assertFalse(mounts["/mnt6"]["rw"])
        self.assertFalse((self.h.vol("disk1s2") / "_provision").exists())

    def test_sshrd_provision_check_fails_closed_on_data_role_mismatch(self):
        self.h.populate_valid_device_for_provision()
        self.h.set_mounts({})

        res = self.h.run_script(
            "sshrd_provision.sh",
            ["--check"],
            extra_env={"FAKE_DATA_BSD": "disk1s5"},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("/mnt2 is '/dev/disk1s2', but the APFS Data role is '/dev/disk1s5'", res.stdout)

    def test_sshrd_provision_check_from_premounted_ro_runs_zero_mount_apfs(self):
        self.h.populate_valid_device_for_provision()
        self.h.set_mounts({
            "/mnt6": {"device": "/dev/disk1s6", "rw": False},
            "/mnt1": {"device": "/dev/disk1s1", "rw": False},
            "/mnt2": {"device": "/dev/disk1s2", "rw": False},
        })
        before_sys = snapshot_dir(self.h.vol("disk1s1"))
        before_data = snapshot_dir(self.h.vol("disk1s2"))
        before_preboot = snapshot_dir(self.h.vol("disk1s6"))

        res = self.h.run_script("sshrd_provision.sh", ["--check"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s1")), before_sys)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s2")), before_data)
        self.assertEqual(snapshot_dir(self.h.vol("disk1s6")), before_preboot)

        entries = self.h.log_entries()
        self.assertEqual([e for e in entries if e["kind"] == "mount_apfs"], [])
        self.assertEqual([e for e in entries if e["kind"] == "sync"], [])
        ssh_cmds = [e["cmd"] for e in entries if e["kind"] == "ssh"]
        for forbidden in ("mount -u -o rw", ".wtest", "mkdir -p /mnt2/_provision", "sync"):
            self.assertFalse(any(forbidden in cmd for cmd in ssh_cmds))

    def test_sshrd_provision_resolv_recovers_from_ro_mounts(self):
        self.h.populate_valid_device_for_provision()
        (self.h.vol("disk1s1") / "private/etc/resolv.conf").unlink()
        self.h.set_mounts({
            "/mnt6": {"device": "/dev/disk1s6", "rw": False},
            "/mnt1": {"device": "/dev/disk1s1", "rw": False},
            "/mnt2": {"device": "/dev/disk1s2", "rw": False},
        })

        res = self.h.run_script("sshrd_provision.sh", ["resolv"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        entries = self.h.log_entries()
        mount_rw_calls = [
            e["args"] for e in entries
            if e["kind"] == "mount" and e["args"][:3] == ["-u", "-o", "rw"]
        ]
        self.assertEqual(
            mount_rw_calls,
            [["-u", "-o", "rw", "/dev/disk1s1"], ["-u", "-o", "rw", "/dev/disk1s2"]],
        )
        ssh_cmds = [e["cmd"] for e in entries if e["kind"] == "ssh"]
        self.assertTrue(any(".wtest" in cmd for cmd in ssh_cmds))
        self.assertTrue(any("mkdir -p /mnt2/_provision" in cmd for cmd in ssh_cmds))
        self.assertTrue(any("sync; sync" in cmd for cmd in ssh_cmds))
        self.assertTrue(self.h.mounts()["/mnt1"]["rw"])
        self.assertTrue(self.h.mounts()["/mnt2"]["rw"])
        self.assertIn("nameserver 1.1.1.1", (self.h.vol("disk1s1") / "private/etc/resolv.conf").read_text())


class Finding4LaunchdCacheGuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="l8-f4-")
        self.addCleanup(tmp.cleanup)
        self.h = WorkspaceHarness(Path(tmp.name))

    def test_source_regression_no_skip_fallback_for_launchd_cache(self):
        builder = (DEVICE_SRC / "fetch_payloads.sh").read_text(encoding="utf-8")
        provisioner = (DEVICE_SRC / "sshrd_provision.sh").read_text(encoding="utf-8")
        self.assertNotIn("IPSW not mounted at $IPSW_ROOT; cannot build the cache", builder)
        self.assertNotIn("no patched cache at $CACHE; build it with fetch_payloads.sh cache", provisioner)

    def test_fetch_payloads_cache_dies_when_stock_missing_and_preserves_stale_output(self):
        boot_work = self.h.device_dir / "boot/work"
        boot_work.mkdir(parents=True)
        stale_plist = boot_work / "launchd.plist"
        stale_plist.write_bytes(b"stale-cache")
        stale_build = boot_work / "launchd.plist.build"
        stale_build.write_text("old-sha\n", encoding="utf-8")

        res = self.h.run_script("fetch_payloads.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("[!] stock launchd cache missing", res.stdout)
        self.assertNotIn("[=]", res.stdout)
        self.assertEqual(stale_plist.read_bytes(), b"stale-cache")
        self.assertEqual(stale_build.read_text(encoding="utf-8"), "old-sha\n")

    def test_fetch_payloads_cache_dies_when_stock_is_symlink_and_preserves_stale_output(self):
        real_stock = self.h.root / "elsewhere.plist"
        real_stock.write_bytes(self.h.stock_cache)
        stock_link = self.h.rootfs_dir / "System/Library/xpc/launchd.plist"
        stock_link.parent.mkdir(parents=True, exist_ok=True)
        stock_link.symlink_to(real_stock)

        boot_work = self.h.device_dir / "boot/work"
        boot_work.mkdir(parents=True)
        stale_plist = boot_work / "launchd.plist"
        stale_plist.write_bytes(b"stale-cache")

        res = self.h.run_script("fetch_payloads.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("[!] stock launchd cache missing", res.stdout)
        self.assertNotIn("[=]", res.stdout)
        self.assertEqual(stale_plist.read_bytes(), b"stale-cache")
        self.assertFalse((boot_work / "launchd.plist.build").exists())

    def test_fetch_payloads_cache_dies_on_sha_or_daemon_mismatch(self):
        self.h.populate_rootfs_cache()

        bad_sha = self.h.run_script(
            "fetch_payloads.sh",
            ["cache"],
            extra_env={"LITER8_LAUNCHD_CACHE_SHA": "0" * 64},
        )
        self.assertNotEqual(bad_sha.returncode, 0)
        self.assertIn("[!] stock launchd cache sha256 mismatch", bad_sha.stdout)

        bad_count = self.h.run_script(
            "fetch_payloads.sh",
            ["cache"],
            extra_env={"LITER8_LAUNCHD_CACHE_DAEMONS": str(self.h.stock_cache_daemons + 1)},
        )
        self.assertNotEqual(bad_count.returncode, 0)
        self.assertIn("expected", bad_count.stdout)
        self.assertFalse((self.h.device_dir / "boot/work/launchd.plist").exists())
        self.assertFalse((self.h.device_dir / "boot/work/launchd.plist.build").exists())

    def test_fetch_payloads_cache_succeeds_and_writes_build_marker(self):
        self.h.populate_rootfs_cache()
        res = self.h.run_script("fetch_payloads.sh", ["cache"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        built = self.h.device_dir / "boot/work/launchd.plist"
        marker = self.h.device_dir / "boot/work/launchd.plist.build"
        self.assertTrue(built.is_file())
        self.assertTrue(marker.is_file())
        self.assertEqual(marker.read_text(encoding="utf-8").strip(), self.h.stock_cache_sha)
        self.assertFalse((self.h.device_dir / "boot/work/launchd.plist.new").exists())

        doc = plistlib.loads(built.read_bytes())
        ld = doc["LaunchDaemons"]
        self.assertEqual(len(ld), self.h.stock_cache_daemons + 3)
        self.assertEqual(ld[DROPBEAR_CACHE_KEY], DROPBEAR_JOB)
        self.assertEqual(ld[JBBOOT_CACHE_KEY], JBBOOT_JOB)
        self.assertEqual(ld[DDI_CACHE_KEY], DDI_SERVICES_JOB)
        for key in WATCHDOGD_REMOVED_POLICY:
            self.assertNotIn(key, ld[WATCHDOGD_CACHE_KEY])

    def _stage_valid_host_cache(self) -> Path:
        self.h.populate_rootfs_cache()
        res = self.h.run_script("fetch_payloads.sh", ["cache"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return self.h.device_dir / "boot/work/launchd.plist"

    def _prepare_stock_device_for_cache(self) -> Path:
        xpc = self.h.vol("disk1s1") / "System/Library/xpc"
        for name in ("launchd.plist", "launchd.plist.orig", "launchd.plist.sig", "outside.plist"):
            p = xpc / name
            if p.is_symlink() or p.exists():
                p.unlink()
        self.h.populate_valid_device_for_provision(launchd_cache_bytes=self.h.stock_cache)
        self.h.set_mounts({})
        return xpc / "launchd.plist"

    def test_sshrd_provision_cache_dies_on_invalid_host_cache_variants(self):
        self.h.populate_valid_device_for_provision(launchd_cache_bytes=self.h.stock_cache)
        self.h.set_mounts({})

        # 1. Missing cache
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("[!] no patched cache at boot/work/launchd.plist", res.stdout)
        self.assertNotIn("[=] no patched cache", res.stdout)

        # 2. Symlinked cache
        target = self.h.root / "real_patched.plist"
        target.write_bytes(self.h.patched_cache)
        cache_path = self.h.device_dir / "boot/work/launchd.plist"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.symlink_to(target)
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("[!] no patched cache at boot/work/launchd.plist", res.stdout)
        cache_path.unlink()

        # 3. Missing .build marker
        cache_path.write_bytes(self.h.patched_cache)
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing its .build marker", res.stdout)

        # 4. Wrong .build hash and symlinked .build marker
        marker = self.h.device_dir / "boot/work/launchd.plist.build"
        real_marker = self.h.root / "marker.build"
        real_marker.write_text(self.h.stock_cache_sha + "\n", encoding="utf-8")
        marker.symlink_to(real_marker)
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing its .build marker", res.stdout)
        marker.unlink()

        marker.write_text("f" * 64 + "\n", encoding="utf-8")
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("was built for another profile", res.stdout)

        # Fix marker for remaining tampered-cache checks
        marker.write_text(self.h.stock_cache_sha + "\n", encoding="utf-8")

        # 5. Corrupt plist
        cache_path.write_bytes(b"not-a-plist")
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not a readable launchd service cache", res.stdout)

        # 6. Wrong daemon count
        doc = plistlib.loads(self.h.patched_cache)
        doc["LaunchDaemons"]["/System/Library/LaunchDaemons/com.extra.plist"] = {"Label": "com.extra"}
        cache_path.write_bytes(plistlib.dumps(doc, fmt=plistlib.FMT_BINARY))
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("daemons, expected", res.stdout)

        # 7. Tampered jobs and watchdogd mitigation
        tamper_cases = [
            ("com.jbboot", lambda d: d["LaunchDaemons"][JBBOOT_CACHE_KEY].__setitem__("ProgramArguments", ["/tmp/evil"])),
            ("com.dropbear", lambda d: d["LaunchDaemons"][DROPBEAR_CACHE_KEY].__setitem__("ProgramArguments", ["/tmp/evil"])),
            ("DeveloperDiskImage registration", lambda d: d["LaunchDaemons"][DDI_CACHE_KEY].__setitem__("ProgramArguments", ["/tmp/evil"])),
            ("watchdogd mitigation", lambda d: d["LaunchDaemons"][WATCHDOGD_CACHE_KEY].__setitem__("KeepAlive", {"SuccessfulExit": False})),
        ]
        for expected_msg, mutator in tamper_cases:
            with self.subTest(case=expected_msg):
                tampered = plistlib.loads(self.h.patched_cache)
                mutator(tampered)
                cache_path.write_bytes(plistlib.dumps(tampered, fmt=plistlib.FMT_BINARY))
                res = self.h.run_script("sshrd_provision.sh", ["cache"])
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(expected_msg, res.stdout)

    def test_sshrd_provision_cache_dies_on_device_hash_mismatch_or_missing_sig_without_overwrite(self):
        self._stage_valid_host_cache()

        # Device pristine hash mismatch
        dev_cache = self._prepare_stock_device_for_cache()
        wrong_stock = build_stock_launchd_plist(extra_daemons=3)
        dev_cache.write_bytes(wrong_stock)
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("device launchd cache belongs to another build", res.stdout)
        self.assertEqual(dev_cache.read_bytes(), wrong_stock)
        self.assertFalse(dev_cache.with_name("launchd.plist.orig").exists())

        # Missing launchd.plist.sig
        dev_cache = self._prepare_stock_device_for_cache()
        dev_cache.with_name("launchd.plist.sig").unlink()
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing .sig", res.stdout)
        self.assertEqual(dev_cache.read_bytes(), self.h.stock_cache)
        self.assertFalse(dev_cache.with_name("launchd.plist.orig").exists())

        # Symlinked device cache or symlinked .orig backup
        dev_cache = self._prepare_stock_device_for_cache()
        outside = self.h.vol("disk1s1") / "System/Library/xpc/outside.plist"
        outside.write_bytes(self.h.stock_cache)
        dev_cache.unlink()
        dev_cache.symlink_to(outside)
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("device launchd cache preconditions failed", res.stdout)
        self.assertEqual(outside.read_bytes(), self.h.stock_cache)

        dev_cache = self._prepare_stock_device_for_cache()
        outside.write_bytes(self.h.stock_cache)
        dev_cache.with_name("launchd.plist.orig").symlink_to(outside)
        res = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("device launchd cache preconditions failed", res.stdout)
        self.assertEqual(dev_cache.read_bytes(), self.h.stock_cache)
        self.assertEqual(outside.read_bytes(), self.h.stock_cache)

        # Backup cp failure leaves live cache untouched
        dev_cache = self._prepare_stock_device_for_cache()
        res = self.h.run_script(
            "sshrd_provision.sh",
            ["cache"],
            extra_env={"FAKE_FAIL_CP_SUFFIX": "launchd.plist.orig.part"},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("failed to back up original service cache", res.stdout)
        self.assertEqual(dev_cache.read_bytes(), self.h.stock_cache)
        self.assertFalse(dev_cache.with_name("launchd.plist.orig").exists())

    def test_sshrd_provision_cache_is_idempotent_and_reapplies_when_live_differs(self):
        host_cache = self._stage_valid_host_cache()
        dev_cache = self._prepare_stock_device_for_cache()
        dev_orig = dev_cache.with_name("launchd.plist.orig")

        # 1. First run backs up .orig and deploys patched cache.
        first = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertTrue(dev_orig.is_file())
        self.assertEqual(dev_orig.read_bytes(), self.h.stock_cache)
        self.assertEqual(dev_cache.read_bytes(), host_cache.read_bytes())
        self.assertIn("deployed,", first.stdout)

        # 2. Second run preserves .orig and skips rewriting /mnt1 when SHA matches.
        self.h.clear_log()
        second = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("device launchd cache already matches", second.stdout)
        self.assertEqual(dev_orig.read_bytes(), self.h.stock_cache)
        ssh_cmds = [e["cmd"] for e in self.h.log_entries() if e["kind"] == "ssh"]
        self.assertFalse(any("launchd.plist.usbl8r-new" in cmd for cmd in ssh_cmds))

        # 3. Re-applies when live cache differs while .orig is valid stock.
        stale_live = plistlib.loads(self.h.patched_cache)
        stale_live["LaunchDaemons"][JBBOOT_CACHE_KEY]["ProgramArguments"] = ["/bin/sh", "/old"]
        dev_cache.write_bytes(plistlib.dumps(stale_live, fmt=plistlib.FMT_BINARY))

        self.h.clear_log()
        third = self.h.run_script("sshrd_provision.sh", ["cache"])
        self.assertEqual(third.returncode, 0, third.stdout + third.stderr)
        self.assertIn("deployed,", third.stdout)
        self.assertEqual(dev_orig.read_bytes(), self.h.stock_cache)
        self.assertEqual(dev_cache.read_bytes(), host_cache.read_bytes())

    def test_sshrd_provision_check_requires_no_host_cache_and_validates_device_cache(self):
        self.h.populate_valid_device_for_provision(launchd_cache_bytes=self.h.patched_cache)
        self.h.set_mounts({})
        self.assertFalse((self.h.device_dir / "boot/work/launchd.plist").exists())

        ok_res = self.h.run_script("sshrd_provision.sh", ["--check"])
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertIn("all jobs present, watchdogd mitigated", ok_res.stdout)

        # Tampered com.jbboot on device must fail verify during --check.
        tampered = plistlib.loads(self.h.patched_cache)
        tampered["LaunchDaemons"][JBBOOT_CACHE_KEY]["ProgramArguments"] = ["/tmp/wrong"]
        (self.h.vol("disk1s1") / "System/Library/xpc/launchd.plist").write_bytes(
            plistlib.dumps(tampered, fmt=plistlib.FMT_BINARY)
        )
        bad_res = self.h.run_script("sshrd_provision.sh", ["--check"])
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertIn("MISMATCH com.jbboot", bad_res.stdout)

    def test_sshrd_provision_with_sep_verifies_and_restores_stock_ctkd(self):
        self.h.populate_valid_device_for_provision(launchd_cache_bytes=self.h.patched_cache)
        self.h.set_mounts({})
        sysvol = self.h.vol("disk1s1")
        ctkd = sysvol / "System/Library/Frameworks/CryptoTokenKit.framework/ctkd"
        ctkd_orig = ctkd.with_name("ctkd.orig")
        self.assertEqual(ctkd.read_bytes(), ctkd_orig.read_bytes())

        # 1. --check under LITER8_WITH_SEP=1 passes when ctkd matches stock ctkd.orig.
        ok_res = self.h.run_script("sshrd_provision.sh", ["--check"], extra_env={"LITER8_WITH_SEP": "1"})
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertIn("ctkd (--with-sep stock)", ok_res.stdout)
        self.assertIn("OK", ok_res.stdout)

        # 2. If ctkd was patched (differs from ctkd.orig), --check under LITER8_WITH_SEP=1 fails closed.
        ctkd.write_bytes(b"patched-ctkd")
        bad_res = self.h.run_script("sshrd_provision.sh", ["--check"], extra_env={"LITER8_WITH_SEP": "1"})
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertIn("ctkd (--with-sep stock)", bad_res.stdout)
        self.assertIn("MISMATCH", bad_res.stdout)

        # 3. Running the userland step with LITER8_WITH_SEP=1 restores stock ctkd from ctkd.orig.
        restore_res = self.h.run_script("sshrd_provision.sh", ["userland"], extra_env={"LITER8_WITH_SEP": "1"})
        self.assertEqual(restore_res.returncode, 0, restore_res.stdout + restore_res.stderr)
        self.assertEqual(ctkd.read_bytes(), ctkd_orig.read_bytes())
        self.assertIn("ctkd restored to stock from ctkd.orig (--with-sep)", restore_res.stdout)

        # 4. Armed SEP/iCloud tweak marker fails --check on provision (first boot must stay inert).
        datavol = self.h.vol("disk1s2")
        marker = datavol / "jb/.liter8-icloud"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b"")
        marker.chmod(0o644)
        armed_res = self.h.run_script("sshrd_provision.sh", ["--check"], extra_env={"LITER8_WITH_SEP": "1"})
        self.assertNotEqual(armed_res.returncode, 0)
        self.assertIn("l8icloud/l8cdp first boot", armed_res.stdout)
        self.assertIn("ENABLED", armed_res.stdout)
        marker.unlink()


class L8RebootProvisionGuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="l8-reboot-prov-")
        self.addCleanup(tmp.cleanup)
        self.h = WorkspaceHarness(Path(tmp.name))

    def _populate_host_jbtools(self) -> None:
        for rel in (
            "boot/jbboot.sh",
            "spawnprobe/personaalloc",
            "photoforce/pfwatch",
            "photoforce/pfruntimeprobe",
        ):
            p = self.h.device_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"#!/bin/sh\n")
            p.chmod(0o755)

    def test_sshrd_provision_jbtools_installs_l8reboot_and_pin_atomically(self):
        self.h.populate_valid_device_for_provision()
        self._populate_host_jbtools()
        sysvol = self.h.vol("disk1s1")
        datavol = self.h.vol("disk1s2")

        dev_bin = sysvol / "usr/local/bin/l8reboot"
        dev_bin.unlink()
        shutil.rmtree(datavol / "root/.liter8")

        self.h.set_mounts({})
        res = self.h.run_script("sshrd_provision.sh", ["jbtools"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        expected_bytes = (self.h.device_dir / "reboot/l8reboot").read_bytes()
        expected_sha = sha256_bytes(expected_bytes)
        self.assertTrue(dev_bin.is_file() and not dev_bin.is_symlink())
        self.assertEqual(dev_bin.read_bytes(), expected_bytes)
        self.assertEqual(dev_bin.stat().st_mode & 0o777, 0o755)
        self.assertFalse((sysvol / "usr/local/bin/l8reboot.usbl8r-new").exists())

        liter8_dir = datavol / "root/.liter8"
        pin_file = liter8_dir / "l8reboot.sha256"
        self.assertTrue(liter8_dir.is_dir() and not liter8_dir.is_symlink())
        self.assertEqual(liter8_dir.stat().st_mode & 0o777, 0o700)
        self.assertTrue(pin_file.is_file() and not pin_file.is_symlink())
        self.assertEqual(pin_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(pin_file.read_text(encoding="utf-8"), expected_sha + "\n")
        self.assertFalse((liter8_dir / "l8reboot.sha256.usbl8r-new").exists())

    def test_sshrd_provision_check_fails_closed_on_l8reboot_and_pin_tampering(self):
        sysvol = self.h.vol("disk1s1")
        datavol = self.h.vol("disk1s2")

        def reset_valid() -> None:
            for p in (
                sysvol / "usr/local/bin/l8reboot",
                datavol / "root/.liter8/l8reboot.sha256",
            ):
                if p.is_symlink() or p.exists():
                    p.unlink()
            self.h.populate_valid_device_for_provision()
            self.h.set_mounts({})

        def tamper_missing_bin():
            (sysvol / "usr/local/bin/l8reboot").unlink()

        def tamper_wrong_bin_bytes():
            (sysvol / "usr/local/bin/l8reboot").write_bytes(b"tampered")

        def tamper_symlink_bin():
            target = sysvol / "usr/local/bin/l8boot"
            p = sysvol / "usr/local/bin/l8reboot"
            p.unlink()
            p.symlink_to(target)

        def tamper_missing_pin():
            (datavol / "root/.liter8/l8reboot.sha256").unlink()

        def tamper_pin_mode():
            (datavol / "root/.liter8/l8reboot.sha256").chmod(0o644)

        def tamper_dir_mode():
            (datavol / "root/.liter8").chmod(0o755)

        def tamper_pin_hash():
            (datavol / "root/.liter8/l8reboot.sha256").write_text("0" * 64 + "\n", encoding="utf-8")

        cases = [
            ("missing_bin", tamper_missing_bin, "ABSENT"),
            ("wrong_bin_bytes", tamper_wrong_bin_bytes, "MISMATCH"),
            ("symlink_bin", tamper_symlink_bin, "UNSAFE"),
            ("missing_pin", tamper_missing_pin, "MISSING"),
            ("pin_mode_0644", tamper_pin_mode, "MISMATCH mode"),
            ("dir_mode_0755", tamper_dir_mode, "UNSAFE dir mode"),
            ("wrong_pin_hash", tamper_pin_hash, "MISMATCH"),
        ]
        for label, mutator, expected_text in cases:
            with self.subTest(case=label):
                reset_valid()
                mutator()
                res = self.h.run_script("sshrd_provision.sh", ["--check"])
                self.assertNotEqual(res.returncode, 0, res.stdout)
                self.assertIn(expected_text, res.stdout)


if __name__ == "__main__":
    unittest.main()
