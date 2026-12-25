#!/usr/bin/env python3
"""Host-only mocked-SSH regression tests for Round 10 finalize.sh fixes.

Covers:
- `--rearm-passcode` CLI parsing, default-off behavior, and missing-dylib skip
- `Preferences` + `LocalAuthenticationUIService` restart in the localauth block
- explicit `skip` reason for a missing com.liter8.roothide-fixlinks.plist
- `dash` / `/usr/bin/sh` dangling-symlink detection in rootless and RootHide layouts

Never touches a real device, sudo, mount, or the network.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DEVICE_SRC = REPO_ROOT / "device"

EXPECTED_IRISIN_PKG = "wiki.qaq.irisin"
EXPECTED_IRISIN_VER = "5.1.11"
EXPECTED_IRISIN_APP = "irisin.app"
EXPECTED_IRISIN_BIN = "irisin"
EXPECTED_ROOTLESS_DEB = "wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb"
EXPECTED_ROOTLESS_SHA = "46d8bc6d341799fbb62946481801cf091483d35e7ac4451c40f8d960e64308db"
EXPECTED_ROOTHIDE_DEB = "wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb"
EXPECTED_ROOTHIDE_SHA = "fc2ab90a57c713dae973bad016fd172b03c3637b37f3f70c309aefad24451740"
VALID_JBROOT_NAME = ".jbroot-0123456789ABCDEF"
SILEO_RH_SHA = "ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636"
KRW_RH_SHA = "2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4"
ELLEKIT_RH_SHA = "741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3"
ELLEKIT_RL_SHA = "e21dc91bdc1be193dc915daecfff45256239b4fe583a36861e662ab1f43906dc"


def write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def log_events(sb: dict[str, object]) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in Path(sb["log_path"]).read_text(encoding="utf-8").splitlines()  # type: ignore[arg-type]
        if line.strip()
    ]


def snapshot_tree(root: Path) -> dict[str, tuple[str, int, str]]:
    snap: dict[str, tuple[str, int, str]] = {}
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
                snap[rel] = ("F", st.st_mode, p.read_bytes().hex())
    return snap


class FinalizeR10Tests(unittest.TestCase):
    """Mocked-SSH regression tests for Round 10 device/finalize.sh fixes."""

    def _create_sandbox(self, *, jb_mode: str) -> dict[str, object]:
        tmp = tempfile.TemporaryDirectory(prefix=f"l8-fin-{jb_mode}-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        device_dir = root / "device"
        tools_dir = root / "tools"
        fake_bin = root / "fake_bin"
        fake_dev_bin = root / "fake_dev_bin"
        dev_root = root / "dev_root"
        log_path = root / "finalize_log.jsonl"
        state_file = root / "dpkg_state.json"
        uicache_db_path = root / "uicache_db.json"
        chown_map_path = root / "chown_map.json"

        for d in (device_dir, tools_dir, fake_bin, fake_dev_bin, dev_root):
            d.mkdir(parents=True)
        (dev_root / "private/var/dropbear").mkdir(parents=True)
        (dev_root / "private/var/containers/Bundle/Application").mkdir(parents=True)
        (dev_root / "private/var/mobile").mkdir(parents=True)
        (dev_root / "private/var/tmp").mkdir(parents=True)
        (dev_root / "private/var/root").mkdir(parents=True)
        (dev_root / "var").symlink_to("private/var")
        (dev_root / "tmp").symlink_to("private/var/tmp")
        (dev_root / "Applications").mkdir(parents=True)
        (dev_root / "usr/local/bin").mkdir(parents=True)
        log_path.write_text("", encoding="utf-8")
        state_file.write_text(json.dumps({"installed": {"dash": ["0.5.12", "install ok installed"]}, "holds": []}), encoding="utf-8")
        uicache_db_path.write_text("[]", encoding="utf-8")
        chown_map_path.write_text("{}", encoding="utf-8")

        (device_dir / "common").mkdir(parents=True, exist_ok=True)
        for fname in (
            "finalize.sh",
            "common/jbroot.sh",
            "askpass-sshpass",
            "ellekit.pin",
            "ellekit-roothide.pin",
            "irisin.pin",
        ):
            shutil.copy2(DEVICE_SRC / fname, device_dir / fname)
        (device_dir / "finalize.sh").chmod(0o755)
        (device_dir / "askpass-sshpass").chmod(0o755)
        (device_dir / "tweaksign").mkdir(parents=True)
        for f in ("tweaksign.sh", "roothide-fixlinks.sh", "liter8-tweaksign.cfg"):
            shutil.copy2(DEVICE_SRC / "tweaksign" / f, device_dir / "tweaksign" / f)
        (device_dir / "reboot").mkdir(parents=True)
        shutil.copy2(DEVICE_SRC / "reboot/l8reboot-wrapper.sh", device_dir / "reboot/l8reboot-wrapper.sh")
        write_executable(
            device_dir / "setup_shell.sh",
            "#!/bin/sh\nexit 0\n",
        )

        # Fake host tools
        write_executable(
            fake_bin / "otool",
            r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
target = Path(args[-1]) if args else None
data = target.read_bytes() if target and target.is_file() else b""
if b"VARJB_RPATH_ONLY" in data:
    rpaths = ["/var/jb/usr/local/lib", "/var/jb/usr/lib"]
elif b"VARJB_WITH_RO_RPATH" in data:
    rpaths = ["@loader_path/.jbroot/usr/local/lib", "@loader_path/.jbroot/usr/lib", "/var/jb/usr/lib"]
elif b"NO_IRISIN_RO_RPATH" in data:
    rpaths = ["/usr/lib/swift"]
elif b"sanitized-irisin" in data:
    rpaths = ["/usr/lib/swift", "@executable_path/Frameworks", "@loader_path/.jbroot/usr/lib"]
elif b"sanitized-8ent-sileo" in data:
    rpaths = ["@loader_path/.jbroot/usr/local/lib", "@loader_path/.jbroot/usr/lib"]
else:
    rpaths = ["/usr/lib/swift"]
print(f"{target}:")
for idx, rp in enumerate(rpaths):
    print(f"Load command {idx}")
    print("          cmd LC_RPATH")
    print("      cmdsize 48")
    print(f"         path {rp} (offset 12)")
""",
        )
        write_executable(
            tools_dir / "ldid_macosx_arm64",
            r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
if "-v" in args:
    print("Link Identity Editor")
    sys.exit(1)
if "-e" in args:
    data = Path(args[-1]).read_bytes() if Path(args[-1]).is_file() else b""
    if b"WITH_GET_TASK_ALLOW" in data:
        print('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>get-task-allow</key><true/><key>platform-application</key><true/></dict></plist>')
    elif b"irisin" in data.lower() or "irisin" in args[-1].lower():
        print('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>platform-application</key><true/><key>wiki.qaq.irisin.client</key><true/></dict></plist>')
    elif "sileo" in args[-1].lower() or b"sileo" in data.lower() or "givemeroot" in args[-1].lower():
        print('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>platform-application</key><true/></dict></plist>')
    sys.exit(0)
sys.exit(0)
""",
        )
        write_executable(
            fake_bin / "codesign",
            r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
target = Path(args[-1]) if args else None
if target is None or not target.exists():
    sys.exit(1)
if target.is_dir():
    # Bundle check succeeds if main binary is not marked BAD_SIG.
    for cand in (target / "Sileo", target / "irisin"):
        if cand.is_file() and b"BAD_SIG" in cand.read_bytes():
            sys.exit(1)
    sys.exit(0)
data = target.read_bytes()
if b"BAD_SIG" in data:
    sys.exit(1)
if "-dv" in args:
    if b"NON_ADHOC_SIG" in data:
        print("Signature=none\nflags=0x0(none)")
    else:
        print("Signature=adhoc\nflags=0x2(adhoc)")
    sys.exit(0)
sys.exit(0)
""",
        )
        write_executable(fake_bin / "iproxy", "#!/bin/sh\nexit 1\n")

        # Fake SSH rewriting device paths to dev_root
        write_executable(
            fake_bin / "ssh",
            r"""#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_FIN_DEV"])
log_path = Path(os.environ["FAKE_FIN_LOG"])
fake_dev_bin = os.environ["FAKE_FIN_BIN"]

args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("-o", "-p", "-i", "-l", "-F", "-c"):
        i += 2
    elif args[i].startswith("-"):
        i += 1
    else:
        break
remote_cmd = " ".join(args[i + 1 :])

with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({"kind": "ssh", "cmd": remote_cmd}) + "\n")

if remote_cmd.strip() == "exit 0":
    sys.exit(0)
if remote_cmd.strip() == "/sbin/mount":
    print("/dev/disk1s1 on / (apfs, local, read-only)")
    print("/dev/disk1s2 on /private/var (apfs, local, journaled)")
    sys.exit(0)

cmd = remote_cmd.replace("/rootfs/var/mobile/jbboot.log", "/var/mobile/jbboot.log")
cmd = cmd.replace(":/var/jb/usr/bin/zsh", "__KEEP_MASTER_ZSH__")
for prefix in (
    "/private/var",
    "/var",
    "/tmp",
    "/Applications/Sileo.app",
    "/Applications/irisin.app",
    "/usr/local/bin",
):
    cmd = re.sub(
        r"(?<![A-Za-z0-9_.-])" + re.escape(prefix) + r"(?=/|\s|'|$|\")",
        lambda m: str(dev_root) + m.group(0),
        cmd,
    )
cmd = cmd.replace("__KEEP_MASTER_ZSH__", ":/var/jb/usr/bin/zsh")
cmd = cmd.replace("/bin/ps aux", f"{fake_dev_bin}/ps aux")
cmd = cmd.replace("/sbin/mount", f"{fake_dev_bin}/mount")

env = os.environ.copy()
env["PATH"] = f"{fake_dev_bin}:{env.get('PATH', '')}"
stdin_data = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
proc = subprocess.run(["/bin/sh", "-c", cmd], input=stdin_data, env=env)
sys.exit(proc.returncode)
""",
        )

        # Fake device binaries
        write_executable(
            fake_dev_bin / "ls",
            r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
p = subprocess.run(["/bin/ls", *args], capture_output=True, text=True)
if p.stderr:
    sys.stderr.write(p.stderr)
if p.returncode != 0:
    sys.exit(p.returncode)
if not any(a.startswith("-") and "n" in a[1:] for a in args):
    sys.stdout.write(p.stdout)
    sys.exit(0)

chown_map_file = os.environ.get("FAKE_FIN_CHOWN_MAP")
chown_map = (
    json.loads(Path(chown_map_file).read_text(encoding="utf-8"))
    if chown_map_file and Path(chown_map_file).is_file()
    else {}
)
targets = [a for a in args if not a.startswith("-")]
out = []
for idx_line, line in enumerate(p.stdout.splitlines(keepends=True)):
    parts = line.split(None, 8)
    if len(parts) >= 9 and parts[2].isdigit() and parts[3].isdigit():
        raw_name = parts[8].rstrip("\n")
        if " -> " in raw_name and parts[0].startswith("l"):
            raw_name = raw_name.split(" -> ", 1)[0]
        lookup_src = (
            raw_name
            if (os.path.exists(raw_name) or os.path.islink(raw_name))
            else (targets[idx_line] if len(targets) > idx_line else raw_name)
        )
        key = os.path.abspath(lookup_src) if os.path.islink(lookup_src) else os.path.realpath(lookup_src)
        uid, gid = chown_map.get(key, ["0", "0"])
        line = f"{parts[0]} {parts[1]} {uid} {gid} {parts[4]} {parts[5]} {parts[6]} {parts[7]} {parts[8]}"
    out.append(line)
sys.stdout.write("".join(out))
""",
        )
        write_executable(fake_dev_bin / "ps", "#!/bin/sh\necho 'root 42 0.0 0.1 /usr/local/bin/pfwatch'\n")
        write_executable(
            fake_dev_bin / "chown",
            r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = [a for a in sys.argv[1:] if not a.startswith("-")]
if len(args) < 2:
    sys.exit(0)
owner = args[0]
u_raw, g_raw = owner.split(":", 1) if ":" in owner else (owner, "0")
uid = "0" if u_raw in ("root", "0", "") else ("501" if u_raw == "mobile" else u_raw)
gid = "0" if g_raw in ("wheel", "0", "") else ("501" if g_raw == "mobile" else g_raw)

map_file = Path(os.environ["FAKE_FIN_CHOWN_MAP"])
data = json.loads(map_file.read_text(encoding="utf-8")) if map_file.is_file() else {}
for target in args[1:]:
    if not (os.path.exists(target) or os.path.islink(target)):
        sys.stderr.write(f"chown: {target}: No such file or directory\n")
        sys.exit(1)
    key = os.path.abspath(target) if os.path.islink(target) else os.path.realpath(target)
    data[key] = [uid, gid]
map_file.write_text(json.dumps(data), encoding="utf-8")
""",
        )
        write_executable(
            fake_dev_bin / "sha256sum",
            r"""#!/usr/bin/env python3
import hashlib, sys
for p in sys.argv[1:]:
    with open(p, "rb") as f:
        print(f"{hashlib.sha256(f.read()).hexdigest()}  {p}")
""",
        )

        # Populate common device state
        for k in ("rsa", "ecdsa", "dss"):
            kf = dev_root / f"private/var/dropbear/dropbear_{k}_host_key"
            kf.write_bytes(b"key")
            kf.chmod(0o600)
        (dev_root / "private/var/mobile/jbboot.log").write_text(
            "persona 99 created\nicon read token ready\n", encoding="utf-8"
        )
        (dev_root / "private/var/tmp/sbext.token").write_text("tok", encoding="utf-8")
        write_executable(dev_root / "usr/local/bin/l8boot", "#!/bin/sh\nexit 0\n")
        write_executable(dev_root / "usr/local/bin/l8reboot", "#!/bin/sh\nexit 0\n")

        if jb_mode == "roothide":
            jbroot = dev_root / "private/var/containers/Bundle/Application" / VALID_JBROOT_NAME
            jbroot.mkdir(parents=True, exist_ok=True)
            (jbroot / ".jbroot").symlink_to(".")
            (jbroot / ".procursus_strapped").write_bytes(b"")
            (jbroot / ".installed_usbl8r").write_bytes(b"")
            (jbroot / ".thebootstrapped").write_text("5\n", encoding="utf-8")
            payload_dir = device_dir / "payload-roothide"
        else:
            jbroot = dev_root / "private/var/jb"
            jbroot.mkdir(parents=True, exist_ok=True)
            (jbroot / ".liter8-system-apps-registered").write_bytes(b"")
            payload_dir = device_dir / "payload"

        for d in ("bin", "usr/bin", "usr/sbin", "sbin", "etc", "usr/lib/ellekit", "usr/lib/TweakInject", "usr/share/doc/ellekit"):
            (jbroot / d).mkdir(parents=True, exist_ok=True)
        for tool_name in ("ls", "ps", "chown", "sha256sum"):
            shutil.copy2(fake_dev_bin / tool_name, jbroot / "usr/bin" / tool_name)
        write_executable(jbroot / "bin/sh", '#!/bin/sh\nexec /bin/sh "$@"\n')
        write_executable(jbroot / "usr/bin/zsh", "#!/bin/sh\nexit 0\n")
        (jbroot / "etc/pwd.db").write_bytes(b"pwd")
        (jbroot / "etc/spwd.db").write_bytes(b"spwd")
        shell_path = "/var/jb/usr/bin/zsh" if jb_mode == "rootless" else "/usr/bin/zsh"
        mock_hash = "$6$mocksalt$mockhashvalue/0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef"
        (jbroot / "etc/master.passwd").write_text(
            f"root:{mock_hash}:0:0::0:0:Admin:/var/root:{shell_path}\n"
            f"mobile:{mock_hash}:501:501::0:0:Mobile:/var/mobile:{shell_path}\n",
            encoding="utf-8",
        )
        write_executable(
            jbroot / "usr/bin/lhookctl",
            "#!/bin/sh\n[ \"$1\" = status ] && echo 'enabled for this boot'\nexit 0\n",
        )
        write_executable(
            jbroot / "usr/bin/killall",
            f'#!/bin/sh\nprintf \'{{"kind":"killall","args":"%s"}}\\n\' "$*" >> "{log_path}"\nexit 0\n',
        )
        write_executable(
            jbroot / "usr/bin/uicache",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
db_path = Path({str(uicache_db_path)!r})
log_path = Path({str(log_path)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({{"kind": "uicache", "args": " ".join(args)}}) + "\\n")
if args == ["-l"]:
    for line in (json.loads(db_path.read_text()) if db_path.is_file() else []):
        print(line)
sys.exit(0)
""",
        )
        write_executable(
            jbroot / "usr/bin/ldid",
            """#!/bin/sh
for a in "$@"; do
    [ "$a" = "-h" ] && { echo "CodeDirectory version=20400 flags=0x2(adhoc)"; echo "Identifier=com.liter8.stub"; exit 0; }
done
exit 0
""",
        )
        write_executable(
            jbroot / "usr/bin/dpkg",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state_path = Path({str(state_file)!r})
jbroot = Path({str(jbroot)!r})
log_path = Path({str(log_path)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({{"kind": "dpkg", "args": args}}) + "\\n")
state = json.loads(state_path.read_text())
if args and args[0] == "-V":
    # dpkg -V reports to stdout with status 0 when it finds problems; the
    # caller only reads an empty output as "verified".
    if "dash" in args[1:] and not (jbroot / "usr/bin/dash").exists():
        print("missing     /usr/bin/dash")
    sys.exit(0)
if args == ["--configure", "-a"]:
    # Maintainer scripts run through sh; without dash they cannot execute.
    sys.exit(0 if (jbroot / "usr/bin/dash").is_file() else 1)
if args and args[0] == "-i":
    for arg in args[1:]:
        name = Path(arg).name
        if "ellekit" in name:
            state["installed"]["ellekit"] = ("1.2-3" if {jb_mode == 'roothide'!r} else "1.2", "install ok installed")
            for lib in ("ellekit/libinjector.dylib", "ellekit/MobileSafety.dylib", "libellekit.dylib"):
                p = jbroot / "usr/lib" / lib
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"\\xcf\\xfa\\xed\\xfe" + lib.encode())
                p.chmod(0o644)
            (jbroot / "usr/lib/TweakLoader.dylib").unlink(missing_ok=True)
            (jbroot / "usr/lib/TweakLoader.dylib").symlink_to("/usr/lib/ellekit/libinjector.dylib")
            (jbroot / "usr/lib/TweakInject.dylib").unlink(missing_ok=True)
            (jbroot / "usr/lib/TweakInject.dylib").symlink_to("/usr/lib/ellekit/libinjector.dylib")
            for sym in ("libsubstrate.dylib", "libhooker.dylib", "libblackjack.dylib"):
                (jbroot / "usr/lib" / sym).unlink(missing_ok=True)
                (jbroot / "usr/lib" / sym).symlink_to("/usr/lib/libellekit.dylib")
            cs = jbroot / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
            cs.parent.mkdir(parents=True, exist_ok=True)
            cs.unlink(missing_ok=True)
            cs.symlink_to("/usr/lib/libellekit.dylib")
        elif "libkrw0-dummy" in name:
            state["installed"]["libkrw0-dummy"] = ("1.0", "install ok installed")
        elif "sileo" in name:
            state["installed"]["org.coolstar.sileo"] = ("2.5.1-14", "install ok installed")
            sa = jbroot / "Applications/Sileo.app"
            sa.mkdir(parents=True, exist_ok=True)
            (sa / "Sileo").write_bytes(b"upstream-sileo")
            (sa / "giveMeRoot").write_bytes(b"upstream-gmr")
        elif "irisin" in name:
            state["installed"][{EXPECTED_IRISIN_PKG!r}] = ({EXPECTED_IRISIN_VER!r}, "install ok installed")
            ia = jbroot / "Applications" / {EXPECTED_IRISIN_APP!r}
            ia.mkdir(parents=True, exist_ok=True)
            bin_bytes = b"VARJB_WITH_RO_RPATH" if {jb_mode == 'roothide'!r} else b"rootless-irisin-adhoc"
            (ia / {EXPECTED_IRISIN_BIN!r}).write_bytes(bin_bytes)
            (ia / {EXPECTED_IRISIN_BIN!r}).chmod(0o755)
            (jbroot / "usr/libexec").mkdir(parents=True, exist_ok=True)
            (jbroot / "usr/libexec/irisind").write_bytes(b"irisind")
            (jbroot / "usr/libexec/irisind").chmod(0o755)
            (jbroot / "usr/libexec/irisin-install").write_bytes(b"irisin-install")
            (jbroot / "usr/libexec/irisin-install").chmod(0o755)
            (jbroot / "usr/bin/irisin-cli").write_bytes(b"irisin-cli")
            (jbroot / "usr/bin/irisin-cli").chmod(0o755)
    state_path.write_text(json.dumps(state))
sys.exit(0)
""",
        )
        write_executable(
            jbroot / "usr/bin/dpkg-deb",
            """#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ["-f"] and len(args) == 3:
    print({"Package": "dash", "Version": "0.5.12"}.get(args[2], ""))
    sys.exit(0)
if args[:1] == ["-x"] and len(args) == 3:
    out = Path(args[2]) / "usr/bin"
    out.mkdir(parents=True, exist_ok=True)
    (out / "dash").write_text("#!/bin/sh\\nexit 0\\n")
    (out / "dash").chmod(0o755)
    sys.exit(0)
sys.exit(2)
""",
        )
        write_executable(
            jbroot / "usr/bin/dpkg-query",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state = json.loads(Path({str(state_file)!r}).read_text())
args = sys.argv[1:]
pkg = args[-1]
fmt = ""
for a in args:
    if a.startswith("-f="):
        fmt = a[3:]
if pkg not in state["installed"]:
    sys.exit(1)
ver, status = state["installed"][pkg]
out = fmt.replace("${{Version}}", ver).replace("${{Status}}", status).replace("\\\\n", "\\n")
sys.stdout.write(out)
""",
        )
        write_executable(
            jbroot / "usr/bin/apt-get",
            f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
state = json.loads(Path({str(state_file)!r}).read_text())
log_path = Path({str(log_path)!r})
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({{"kind": "apt-get", "args": sys.argv[1:]}}) + "\\n")
if "check" in sys.argv[1:]:
    has_pm = ("org.coolstar.sileo" in state["installed"]) or ({EXPECTED_IRISIN_PKG!r} in state["installed"])
    sys.exit(0 if has_pm else 1)
jbroot = Path({str(jbroot)!r})
dash_ok = (jbroot / "usr/bin/dash").is_file()
if sys.argv[1:] == ["install", "--reinstall", "-y", "--download-only", "dash"]:
    # Download-only never runs dpkg, so it works while sh is broken.
    if os.environ.get("FAKE_FIN_NO_DASH_DOWNLOAD"):
        sys.exit(100)
    cache = jbroot / "var/cache/apt/archives"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "dash_0.5.12_iphoneos-arm64e.deb").write_bytes(b"synthetic-dash-deb")
    sys.exit(0)
if sys.argv[1:4] == ["install", "--reinstall", "-y"] and sys.argv[4:] == ["dash"]:
    # Real device: apt configures pending packages through sh first, so a
    # reinstall fails while usr/bin/dash is missing (dpkg hook exit 32512).
    if not dash_ok:
        sys.exit(100)
    if not os.environ.get("FAKE_FIN_NO_DASH_REPAIR"):
        dash = jbroot / "usr/bin/dash"
        dash.write_text("#!/bin/sh\\nexit 0\\n")
        dash.chmod(0o755)
        # usr/bin/sh -> dash, and bin/sh -> .jbroot/usr/bin/dash like procursus.
        usr_sh = jbroot / "usr/bin/sh"
        if usr_sh.is_symlink() or usr_sh.exists():
            usr_sh.unlink()
        usr_sh.symlink_to("dash")
        bin_sh = jbroot / "bin/sh"
        if bin_sh.is_symlink() or bin_sh.exists():
            bin_sh.unlink()
        # /bin/.jbroot is only synthesized by roothide-fixlinks, which this
        # sandbox does not run, so bin/sh points straight at the binary here.
        bin_sh.symlink_to("../usr/bin/dash")
sys.exit(0)
""",
        )
        write_executable(
            jbroot / "usr/bin/apt-mark",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text())
args = sys.argv[1:]
if len(args) >= 2 and args[0] == "hold":
    for pkg in args[1:]:
        if pkg not in state["holds"]:
            state["holds"].append(pkg)
    state_path.write_text(json.dumps(state))
elif len(args) >= 1 and args[0] == "showhold":
    want = set(args[1:])
    for pkg in state["holds"]:
        if not want or pkg in want:
            print(pkg)
sys.exit(0)
""",
        )

        # In rootless mode, pre-install ellekit (absent deb -> skipped cleanly) or mark complete.
        if jb_mode == "rootless":
            # Keep tweak stack absent so ellekit/tweaksign complete cleanly; test focuses on Irisin vs Sileo.
            ts_dst = jbroot / "usr/libexec/liter8/tweaksign"
            ts_dst.parent.mkdir(parents=True, exist_ok=True)
            ts_dst.write_bytes((DEVICE_SRC / "tweaksign/tweaksign.sh").read_bytes())
            ts_dst.chmod(0o755)
            cfg_dst = jbroot / "etc/dpkg/dpkg.cfg.d/liter8-tweaksign"
            cfg_dst.parent.mkdir(parents=True, exist_ok=True)
            cfg_dst.write_bytes((DEVICE_SRC / "tweaksign/liter8-tweaksign.cfg").read_bytes())
            cfg_dst.chmod(0o644)
            l8r_dst = jbroot / "usr/bin/l8reboot"
            l8r_dst.write_bytes((DEVICE_SRC / "reboot/l8reboot-wrapper.sh").read_bytes())
            l8r_dst.chmod(0o755)
            (jbroot / ".lhook_autoenable").write_bytes(b"")
            (jbroot / ".lhook_autoenable").chmod(0o644)

        # Stage host payloads
        payload_dir.mkdir(parents=True, exist_ok=True)
        if jb_mode == "roothide":
            for shim in ("l8persona", "l8files", "l8lsrebuild"):
                (jbroot / f"usr/lib/TweakInject/{shim}.dylib").write_bytes(b"shim")
                (jbroot / f"usr/lib/TweakInject/{shim}.plist").write_text("<plist/>", encoding="utf-8")
            (payload_dir / "tweaks").mkdir(parents=True, exist_ok=True)
            (payload_dir / "tweaks/ellekit.deb").write_bytes(b"synthetic-ellekit-rh")
            (payload_dir / "libkrw0-dummy.deb").write_bytes(b"synthetic-krw-rh")
            (payload_dir / "sileo-roothide.deb").write_bytes(b"synthetic-sileo-rh")
            (payload_dir / EXPECTED_ROOTHIDE_DEB).write_bytes(b"synthetic-irisin-rh")
            (payload_dir / "irisin.deb").write_bytes(b"synthetic-irisin-rh")
            sa = payload_dir / "Sileo.app"
            sa.mkdir()
            (sa / "Sileo").write_bytes(b"sanitized-8ent-sileo")
            (sa / "Sileo").chmod(0o755)
            (sa / "giveMeRoot").write_bytes(b"sanitized-gmr")
            (sa / "giveMeRoot").chmod(0o4755)
            ia = payload_dir / EXPECTED_IRISIN_APP
            ia.mkdir()
            (ia / EXPECTED_IRISIN_BIN).write_bytes(b"sanitized-irisin")
            (ia / EXPECTED_IRISIN_BIN).chmod(0o755)
        else:
            (payload_dir / EXPECTED_ROOTLESS_DEB).write_bytes(b"synthetic-irisin-rl")
            (payload_dir / "irisin.deb").write_bytes(b"synthetic-irisin-rl")

        # Sha256 shim matching the synthetic debs above (all other files hashed genuinely).
        sha_shim_dir = root / "sha_shim"
        sha_shim_dir.mkdir()
        write_executable(
            sha_shim_dir / "shasum",
            f"""#!/usr/bin/env python3
import subprocess, sys
args = sys.argv[1:]
target = args[-1] if args and not args[-1].startswith("-") else None
pinned = {{
    "ellekit.deb": {ELLEKIT_RH_SHA!r},
    "libkrw0-dummy.deb": {KRW_RH_SHA!r},
    "sileo-roothide.deb": {SILEO_RH_SHA!r},
    {EXPECTED_ROOTHIDE_DEB!r}: {EXPECTED_ROOTHIDE_SHA!r},
    {EXPECTED_ROOTLESS_DEB!r}: {EXPECTED_ROOTLESS_SHA!r},
    "irisin.deb": {EXPECTED_ROOTHIDE_SHA if jb_mode == 'roothide' else EXPECTED_ROOTLESS_SHA!r},
}}
if target:
    name = target.rsplit("/", 1)[-1]
    if name in pinned:
        print(f"{{pinned[name]}}  {{target}}")
        sys.exit(0)
sys.exit(subprocess.run(["/usr/bin/shasum", *args]).returncode)
""",
        )

        return {
            "root": root,
            "device_dir": device_dir,
            "fake_bin": fake_bin,
            "fake_dev_bin": fake_dev_bin,
            "sha_shim_dir": sha_shim_dir,
            "dev_root": dev_root,
            "jbroot": jbroot,
            "payload_dir": payload_dir,
            "log_path": log_path,
            "state_file": state_file,
            "chown_map_path": chown_map_path,
        }

    def _run_finalize(
        self,
        sb: dict[str, object],
        args: list[str],
        *,
        jb_mode: str,
        pkg_manager: str | None,
        use_sha_shim: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        path_parts = [str(sb["fake_bin"]), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        if use_sha_shim:
            path_parts.insert(0, str(sb["sha_shim_dir"]))
        env = {
            "PATH": ":".join(path_parts),
            "HOME": str(sb["root"]),
            "TMPDIR": str(sb["root"] / "tmp"),  # type: ignore[operator]
            "FAKE_FIN_DEV": str(sb["dev_root"]),
            "FAKE_FIN_LOG": str(sb["log_path"]),
            "FAKE_FIN_BIN": str(sb["fake_dev_bin"]),
            "FAKE_FIN_CHOWN_MAP": str(sb["chown_map_path"]),
            "LITER8_JB_MODE": jb_mode,
        }
        (sb["root"] / "tmp").mkdir(exist_ok=True)  # type: ignore[operator]
        if pkg_manager is not None:
            env["LITER8_PKG_MANAGER"] = pkg_manager
        env.update(extra_env or {})
        return subprocess.run(
            ["/bin/zsh", str(sb["device_dir"] / "finalize.sh"), *args],  # type: ignore[operator]
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def _killall_args(self, sb: dict[str, object]) -> list[str]:
        return [
            str(e["args"])
            for e in log_events(sb)
            if e.get("kind") == "killall"
        ]

    def test_rearm_passcode_cli_parsing_and_default_off(self) -> None:
        # Unknown options fail before any SSH connection is attempted.
        sb_bad = self._create_sandbox(jb_mode="rootless")
        log = Path(sb_bad["log_path"])  # type: ignore[arg-type]
        log.write_text("", encoding="utf-8")
        bad = self._run_finalize(
            sb_bad, ["--bogus"], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("unknown argument: --bogus", bad.stdout + bad.stderr)
        self.assertEqual(log.read_text(encoding="utf-8"), "")

        # Default apply never arms .liter8-localauth, even with a stale passcode DB
        # and l8localauth.dylib installed.
        sb_default = self._create_sandbox(jb_mode="rootless")
        jb_default = Path(sb_default["jbroot"])  # type: ignore[arg-type]
        (jb_default / "usr/lib/TweakInject/l8localauth.dylib").write_bytes(b"la")
        prefs = jb_default / "var/mobile/Library/Preferences"
        prefs.mkdir(parents=True, exist_ok=True)
        (prefs / "com.liter8.passcode.db").write_bytes(b"stale")
        res_default = self._run_finalize(
            sb_default, [], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertEqual(
            res_default.returncode, 0, res_default.stdout + res_default.stderr
        )
        self.assertFalse((jb_default / ".liter8-localauth").exists())
        self.assertNotIn("--rearm-passcode", res_default.stdout)
        kills_default = self._killall_args(sb_default)
        self.assertFalse(
            any("LocalAuthenticationUIService" in k for k in kills_default),
            kills_default,
        )
        self.assertFalse(any("coreauthd" in k for k in kills_default), kills_default)

        # Explicit --rearm-passcode arms a 0644 empty marker and restarts the
        # passcode stack processes including Preferences.
        sb_rearm = self._create_sandbox(jb_mode="rootless")
        jb_rearm = Path(sb_rearm["jbroot"])  # type: ignore[arg-type]
        (jb_rearm / "usr/lib/TweakInject/l8localauth.dylib").write_bytes(b"la")
        res_rearm = self._run_finalize(
            sb_rearm, ["--rearm-passcode"], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertEqual(
            res_rearm.returncode, 0, res_rearm.stdout + res_rearm.stderr
        )
        marker = jb_rearm / ".liter8-localauth"
        self.assertTrue(marker.is_file())
        self.assertEqual(marker.read_bytes(), b"")
        self.assertEqual(marker.stat().st_mode & 0o777, 0o644)
        self.assertIn(
            "armed /private/var/jb/.liter8-localauth (--rearm-passcode)",
            res_rearm.stdout,
        )
        kills_rearm = self._killall_args(sb_rearm)
        self.assertIn("-9 coreauthd", kills_rearm)
        self.assertIn("-9 LocalAuthenticationUIService Preferences", kills_rearm)

        # Without l8localauth.dylib, --rearm-passcode skips cleanly and arms nothing.
        sb_missing = self._create_sandbox(jb_mode="rootless")
        jb_missing = Path(sb_missing["jbroot"])  # type: ignore[arg-type]
        res_missing = self._run_finalize(
            sb_missing, ["--rearm-passcode"], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertEqual(
            res_missing.returncode, 0, res_missing.stdout + res_missing.stderr
        )
        self.assertIn("skipped --rearm-passcode:", res_missing.stdout)
        self.assertIn("l8localauth.dylib is not installed", res_missing.stdout)
        self.assertFalse((jb_missing / ".liter8-localauth").exists())

        # --check --rearm-passcode is read-only and reports pending, and accepts
        # the flag in either argument order.
        sb_check = self._create_sandbox(jb_mode="rootless")
        jb_check = Path(sb_check["jbroot"])  # type: ignore[arg-type]
        dylib = jb_check / "usr/lib/TweakInject/l8localauth.dylib"
        dylib.write_bytes(b"la")
        chk_pending = self._run_finalize(
            sb_check,
            ["--check", "--rearm-passcode"],
            jb_mode="rootless",
            pkg_manager="sileo",
        )
        self.assertNotEqual(chk_pending.returncode, 0)
        self.assertIn(
            "PENDING: --rearm-passcode requested but /private/var/jb/.liter8-localauth is not armed",
            chk_pending.stdout,
        )
        self.assertFalse((jb_check / ".liter8-localauth").exists())
        dylib.unlink()
        chk_nodylib = self._run_finalize(
            sb_check,
            ["--rearm-passcode", "--check"],
            jb_mode="rootless",
            pkg_manager="sileo",
        )
        self.assertNotEqual(chk_nodylib.returncode, 0)
        self.assertIn(
            "PENDING: --rearm-passcode requested but /var/jb/usr/lib/TweakInject/l8localauth.dylib is not installed",
            chk_nodylib.stdout,
        )
        self.assertFalse((jb_check / ".liter8-localauth").exists())

    def test_localauth_restart_block_includes_preferences_and_lauis(self) -> None:
        src = (DEVICE_SRC / "finalize.sh").read_text(encoding="utf-8")
        marker = 'if trusted_marker_on_device "$LOCALAUTH_MARKER"; then'
        self.assertIn(marker, src)
        block = src.split(marker, 1)[1].split("\n    fi\n", 1)[0]
        self.assertIn("-9 coreauthd", block)
        self.assertIn(
            "'$JBROOT/usr/bin/killall' -9 LocalAuthenticationUIService Preferences",
            block,
        )
        sep_block = src.rsplit("if (( WITH_SEP )); then", 1)[1].split("\nfi\n", 1)[0]
        self.assertNotIn("LocalAuthenticationUIService", sep_block)

    def test_missing_fixlinks_plist_reports_explicit_skip_reason(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(
            sb, [], jb_mode="roothide", pkg_manager="sileo"
        )
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        plist = jb / "Library/LaunchDaemons/com.liter8.roothide-fixlinks.plist"
        self.assertTrue(plist.is_file())
        plist.unlink()
        chk = self._run_finalize(
            sb, ["--check"], jb_mode="roothide", pkg_manager="sileo"
        )
        self.assertNotEqual(chk.returncode, 0, chk.stdout)
        self.assertIn(
            f"PENDING: /var/containers/Bundle/Application/{VALID_JBROOT_NAME}/Library/LaunchDaemons/"
            "com.liter8.roothide-fixlinks.plist is missing "
            "(com.liter8.roothide-fixlinks LaunchDaemon not installed)",
            chk.stdout,
        )
        self.assertIn("post-boot finalization is incomplete", chk.stdout)
        self.assertFalse(plist.exists())

    def test_dash_sh_dangling_check_rootless_read_only_and_valid(self) -> None:
        sb = self._create_sandbox(jb_mode="rootless")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(
            sb, [], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        dash = jb / "usr/bin/dash"
        self.assertFalse(dash.exists())
        sh = jb / "usr/bin/sh"
        sh.symlink_to("dash")
        before = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        chk_broken = self._run_finalize(
            sb, ["--check"], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertNotEqual(chk_broken.returncode, 0, chk_broken.stdout)
        self.assertIn(
            "PENDING: /var/jb/usr/bin/sh is a dangling symlink (dash missing)",
            chk_broken.stdout,
        )
        self.assertIn("post-boot finalization is incomplete", chk_broken.stdout)
        after = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        self.assertEqual(before, after)
        write_executable(dash, "#!/bin/sh\nexit 0\n")
        chk_ok = self._run_finalize(
            sb, ["--check"], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)
        self.assertIn("[+] /var/jb/usr/bin/sh resolves and executes", chk_ok.stdout)

    def test_dash_sh_dangling_check_roothide_layout(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(
            sb, [], jb_mode="roothide", pkg_manager="sileo"
        )
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        sh = jb / "usr/bin/sh"
        sh.symlink_to("dash")
        before = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        chk_broken = self._run_finalize(
            sb, ["--check"], jb_mode="roothide", pkg_manager="sileo"
        )
        self.assertNotEqual(chk_broken.returncode, 0, chk_broken.stdout)
        self.assertIn(
            f"PENDING: /var/containers/Bundle/Application/{VALID_JBROOT_NAME}/usr/bin/sh "
            "is a dangling symlink (dash missing)",
            chk_broken.stdout,
        )
        after = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        self.assertEqual(before, after)
        write_executable(jb / "usr/bin/dash", "#!/bin/sh\nexit 0\n")
        chk_ok = self._run_finalize(
            sb, ["--check"], jb_mode="roothide", pkg_manager="sileo"
        )
        self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)
        self.assertIn(
            f"[+] /var/containers/Bundle/Application/{VALID_JBROOT_NAME}/usr/bin/sh "
            "resolves and executes",
            chk_ok.stdout,
        )

    def test_roothide_liblzma_usr_lib_link_for_sileo(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        first = self._run_finalize(sb, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        link = jb / "usr/lib/liblzma.5.dylib"
        self.assertFalse(os.path.lexists(link))  # no liblzma5 installed: nothing to do
        real = jb / "usr/local/lib/liblzma.5.dylib"
        real.parent.mkdir(parents=True, exist_ok=True)
        real.write_bytes(b"lzma")
        before = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        chk = self._run_finalize(sb, ["--check"], jb_mode="roothide", pkg_manager="sileo")
        self.assertNotEqual(chk.returncode, 0, chk.stdout)
        self.assertIn("usr/lib/liblzma.5.dylib is missing", chk.stdout)
        self.assertEqual(before, snapshot_tree(Path(sb["dev_root"])))  # type: ignore[arg-type]
        fix = self._run_finalize(sb, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(fix.returncode, 0, fix.stdout + fix.stderr)
        self.assertEqual(os.readlink(link), "../local/lib/liblzma.5.dylib")
        again = self._run_finalize(sb, ["--check"], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertIn("liblzma.5.dylib resolves under", again.stdout)

    def test_dash_sh_dangling_is_hard_failure_in_apply_mode(self) -> None:
        sb = self._create_sandbox(jb_mode="rootless")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(sb, [], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        (jb / "usr/bin/sh").symlink_to("dash")

        before = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        res = self._run_finalize(sb, [], jb_mode="rootless", pkg_manager="sileo")
        after = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn(
            "/var/jb/usr/bin/sh is a dangling symlink (dash missing)",
            res.stdout,
        )
        self.assertIn("apt-get install --reinstall -y dash", res.stdout)
        self.assertIn("--repair-shell", res.stdout)
        self.assertEqual(before, after, "a failed apply must not mutate the device")
        apt_calls = [e["args"] for e in log_events(sb) if e.get("kind") == "apt-get"]
        self.assertNotIn(
            ["install", "--reinstall", "-y", "dash"],
            apt_calls,
            "dash must never be reinstalled without --repair-shell",
        )

    def test_repair_shell_flag_reinstalls_and_verifies_dash(self) -> None:
        sb = self._create_sandbox(jb_mode="rootless")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(sb, [], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        (jb / "usr/bin/sh").unlink(missing_ok=True)
        (jb / "usr/bin/sh").symlink_to("dash")

        # --check never repairs, even when the flag is given.
        chk = self._run_finalize(
            sb, ["--check", "--repair-shell"], jb_mode="rootless", pkg_manager="sileo"
        )
        self.assertNotEqual(chk.returncode, 0, chk.stdout)
        self.assertIn("PENDING: --repair-shell is not run in --check mode", chk.stdout)
        self.assertNotIn(
            ["install", "--reinstall", "-y", "dash"],
            [e["args"] for e in log_events(sb) if e.get("kind") == "apt-get"],
            "--check must not reinstall dash",
        )
        self.assertFalse((jb / "usr/bin/dash").exists())

        # With the flag, apply reinstalls dash, re-verifies, and the tree ends healthy.
        fix = self._run_finalize(sb, ["--repair-shell"], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(fix.returncode, 0, fix.stdout + fix.stderr)
        self.assertIn("dash reinstalled:", fix.stdout)
        self.assertIn("[+] /var/jb/usr/bin/sh resolves and executes", fix.stdout)
        apt_calls = [e["args"] for e in log_events(sb) if e.get("kind") == "apt-get"]
        self.assertIn(["install", "--reinstall", "-y", "dash"], apt_calls)
        self.assertTrue((jb / "usr/bin/dash").is_file())
        # Order matters: download without dpkg, restore dash, configure the
        # pending packages, and only then let dpkg reinstall dash.
        seq = [
            (e["kind"], e["args"])
            for e in log_events(sb)
            if (e.get("kind") == "apt-get" and "dash" in list(e["args"]))  # type: ignore[call-overload]
            or (e.get("kind") == "dpkg" and e["args"] == ["--configure", "-a"])
        ]
        self.assertEqual(
            seq,
            [
                ("apt-get", ["install", "--reinstall", "-y", "--download-only", "dash"]),
                ("dpkg", ["--configure", "-a"]),
                ("apt-get", ["install", "--reinstall", "-y", "dash"]),
            ],
        )
        self.assertFalse((jb / "usr/bin/.dash.liter8").exists())
        self.assertEqual(list((jb / "var/tmp").glob("liter8-dash.*")), [])
        chk_ok = self._run_finalize(sb, ["--check"], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)

    def test_repair_shell_flag_fails_when_reinstall_does_not_restore_chain(self) -> None:
        sb = self._create_sandbox(jb_mode="rootless")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(sb, [], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        (jb / "usr/bin/sh").unlink(missing_ok=True)
        (jb / "usr/bin/sh").symlink_to("dash")

        env = {"FAKE_FIN_NO_DASH_REPAIR": "1"}
        path_parts = [str(sb["sha_shim_dir"]), str(sb["fake_bin"]), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        run_env = {
            "PATH": ":".join(path_parts),
            "HOME": str(sb["root"]),
            "TMPDIR": str(sb["root"] / "tmp"),  # type: ignore[operator]
            "FAKE_FIN_DEV": str(sb["dev_root"]),
            "FAKE_FIN_LOG": str(sb["log_path"]),
            "FAKE_FIN_BIN": str(sb["fake_dev_bin"]),
            "FAKE_FIN_CHOWN_MAP": str(sb["chown_map_path"]),
            "LITER8_JB_MODE": "rootless",
            "LITER8_PKG_MANAGER": "sileo",
            **env,
        }
        res = subprocess.run(
            ["/bin/zsh", str(Path(sb["device_dir"]) / "finalize.sh"), "--repair-shell"],  # type: ignore[arg-type]
            capture_output=True,
            text=True,
            env=run_env,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("dash reinstall did not restore the shell chain", res.stdout)

    def test_repair_shell_fails_closed_when_dash_package_cannot_be_downloaded(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        jb = Path(sb["jbroot"])  # type: ignore[arg-type]
        apply_res = self._run_finalize(sb, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        (jb / "usr/bin/sh").unlink(missing_ok=True)
        (jb / "usr/bin/sh").symlink_to("dash")
        res = self._run_finalize(
            sb, ["--repair-shell"], jb_mode="roothide", pkg_manager="sileo",
            extra_env={"FAKE_FIN_NO_DASH_DOWNLOAD": "1"},
        )
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("could not restore usr/bin/dash from the dash package: DOWNLOAD_FAIL", res.stdout)
        self.assertFalse((jb / "usr/bin/dash").exists())
        dpkg_calls = [e["args"] for e in log_events(sb) if e.get("kind") == "dpkg"]
        self.assertNotIn(["--configure", "-a"], dpkg_calls)

    def _plant_stored_ddi(self, sb: dict[str, object]) -> Path:
        ddi = Path(sb["dev_root"]) / (  # type: ignore[arg-type]
            "private/var/db/com.apple.security.cryptexd/codex.system/cryptex/com.apple.MobileAsset.DDI"
        )
        ddi.mkdir(parents=True)
        for name in ("cx1p", "gdmg", "ginf", "gtcd", "gtgv", "im4m"):
            (ddi / name).write_bytes(name.encode())
        return ddi

    def test_stored_ddi_is_reported_by_check_without_mutation(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        apply_res = self._run_finalize(sb, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        self.assertIn("no stored Xcode DDI cryptex", apply_res.stdout)
        ddi = self._plant_stored_ddi(sb)
        before = snapshot_tree(Path(sb["dev_root"]))  # type: ignore[arg-type]
        chk = self._run_finalize(
            sb, ["--check", "--clear-stale-ddi"], jb_mode="roothide", pkg_manager="sileo"
        )
        self.assertNotEqual(chk.returncode, 0, chk.stdout)
        self.assertIn("PENDING: stored Xcode DDI cryptex", chk.stdout)
        self.assertIn("--clear-stale-ddi", chk.stdout)
        self.assertEqual(before, snapshot_tree(Path(sb["dev_root"])))  # type: ignore[arg-type]
        self.assertTrue(ddi.is_dir())
        # Apply without the flag warns but never moves it.
        warn = self._run_finalize(sb, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(warn.returncode, 0, warn.stdout + warn.stderr)
        self.assertIn("WARNING: stored Xcode DDI cryptex", warn.stdout)
        self.assertTrue(ddi.is_dir())
        killed = " ".join(self._killall_args(sb))
        self.assertNotIn("cryptexd", killed)

    def test_clear_stale_ddi_moves_it_aside_and_check_passes(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        apply_res = self._run_finalize(sb, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        ddi = self._plant_stored_ddi(sb)
        fix = self._run_finalize(sb, ["--clear-stale-ddi"], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(fix.returncode, 0, fix.stdout + fix.stderr)
        self.assertIn("moved the stored DDI cryptex to", fix.stdout)
        self.assertFalse(ddi.exists())
        baks = list((Path(sb["dev_root"]) / "private/var/root/Library/Liter8").glob("ddi-bak-*/com.apple.MobileAsset.DDI"))  # type: ignore[arg-type]
        self.assertEqual(len(baks), 1)
        self.assertEqual(sorted(p.name for p in baks[0].iterdir()), ["cx1p", "gdmg", "ginf", "gtcd", "gtgv", "im4m"])
        self.assertEqual((baks[0] / "gdmg").read_bytes(), b"gdmg")
        self.assertNotIn("cryptexd", " ".join(self._killall_args(sb)))
        chk = self._run_finalize(sb, ["--check"], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
        self.assertIn("no stored Xcode DDI cryptex", chk.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
