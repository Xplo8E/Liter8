#!/bin/sh
# Build universal arm64+arm64e l8roothide (System-volume RootHide status,
# varclean, and rerandomize helper, ad-hoc flags=0x2, zero entitlements) and
# run host unit tests.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
case "${1:-}" in
    "") ;;
    --host-test-only) HOST_TEST_ONLY=1 ;;
    *) echo "Usage: $0 [--host-test-only]" >&2; exit 2 ;;
esac

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8roothide-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8roothide_arm64 l8roothide_arm64e' EXIT

if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    python3 - "$SANDBOX" <<'PY'
import os, pathlib, subprocess, sys

sandbox = pathlib.Path(sys.argv[1]).resolve()
var_root = sandbox / "var"
apps_dir = var_root / "containers/Bundle/Application"
ag_dir = var_root / "mobile/Containers/Shared/AppGroup"
tmp_dir = var_root / "tmp"
var_jb = var_root / "jb"

old_name = ".jbroot-A1B2C3D4E5F60710"
new_name = ".jbroot-0123456789ABCDEF"
prim = apps_dir / old_name
sec = ag_dir / old_name
(prim / "etc/dpkg/dpkg.cfg.d").mkdir(parents=True)
(prim / "private").mkdir(parents=True)
(sec / "var/mobile/Library/RootHide").mkdir(parents=True)
tmp_dir.mkdir(parents=True)
(var_root / "dropbear").mkdir(parents=True)
(var_root / "dropbear/host_key").write_text("KEEP")
(var_root / "mobile/jbboot.log").write_text("KEEP_LOG")
(var_root / "mobile/Library/Caches/org.coolstar.SileoStore").mkdir(parents=True)
(var_root / "mobile/Library/Caches/com.apple.Safari").mkdir(parents=True)
(var_root / "mobile/log.txt").write_text("TRACE")
(tmp_dir / "sbext.token").write_text("KEEP_TOKEN")
(tmp_dir / "cydia.log").write_text("TRACE")

# Dual-container symlinks
os.symlink(f"{ag_dir}/{old_name}/var", prim / "private/var")
os.symlink("private/var", prim / "var")
os.symlink(f"{apps_dir}/{old_name}", sec / ".jbroot")

# Hook config referencing old_name
hook_cfg = prim / "etc/dpkg/dpkg.cfg.d/liter8-tweaksign"
hook_cfg.write_text(f"post-invoke={apps_dir}/{old_name}/usr/libexec/liter8/tweaksign\n")
(prim / ".liter8-roothide-hooks").write_text("")
(prim / ".liter8-roothide-hooks").chmod(0o644)

bin_path = sandbox / "l8roothide"
subprocess.run([
    "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O2",
    "-DL8_JBROOT_SKIP_UID_CHECK",
    "-DL8_RH_SKIP_SUBPROCESSES",
    f'-DL8_RH_VAR_ROOT="{var_root}"',
    f'-DL8_RH_TMP_DIR="{tmp_dir}"',
    f'-DL8_JBROOT_APPS_DIR="{apps_dir}"',
    f'-DL8_JBROOT_APPGROUP_DIR="{ag_dir}"',
    f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
    f'-DL8_RH_IOS_APPS_PREFIX="{apps_dir}"',
    f'-DL8_RH_IOS_APPGROUP_PREFIX="{ag_dir}"',
    "-I", str(pathlib.Path("../common").resolve()),
    "-I", str(pathlib.Path("../launchdhook").resolve()),
    "l8roothide.c", "-o", str(bin_path),
], check=True)

# 1. status
st = subprocess.run([str(bin_path), "status"], check=True, capture_output=True, text=True)
assert "mode: roothide" in st.stdout, st.stdout
assert "appgroup: dual-container" in st.stdout, st.stdout
assert "roothide_hooks: armed" in st.stdout, st.stdout
assert "cfprefsd_hook: off" in st.stdout, st.stdout
assert "leaks: 0" in st.stdout, st.stdout

(prim / ".liter8-cfprefsd-hook").write_text("")
(prim / ".liter8-cfprefsd-hook").chmod(0o644)
st2 = subprocess.run([str(bin_path), "status"], check=True, capture_output=True, text=True)
assert "cfprefsd_hook: armed" in st2.stdout, st2.stdout

# 2. varclean --check (read-only)
vc_chk = subprocess.run([str(bin_path), "varclean", "--check"], check=True, capture_output=True, text=True)
assert "org.coolstar.SileoStore" in vc_chk.stdout, vc_chk.stdout
assert "cydia.log" in vc_chk.stdout, vc_chk.stdout
assert "log.txt" in vc_chk.stdout, vc_chk.stdout
assert "dropbear" not in vc_chk.stdout, vc_chk.stdout
assert "jbboot.log" not in vc_chk.stdout, vc_chk.stdout
assert "sbext.token" not in vc_chk.stdout, vc_chk.stdout
assert (var_root / "mobile/log.txt").exists()

# 3. varclean apply
vc_run = subprocess.run([str(bin_path), "varclean"], check=True, capture_output=True, text=True)
assert "3 cleaned, 0 failed" in vc_run.stdout, vc_run.stdout
assert not (var_root / "mobile/log.txt").exists()
assert not (tmp_dir / "cydia.log").exists()
assert not (var_root / "mobile/Library/Caches/org.coolstar.SileoStore").exists()
# Protected Apple + Liter8 paths untouched
assert (var_root / "dropbear/host_key").read_text() == "KEEP"
assert (var_root / "mobile/jbboot.log").read_text() == "KEEP_LOG"
assert (tmp_dir / "sbext.token").read_text() == "KEEP_TOKEN"
assert (var_root / "mobile/Library/Caches/com.apple.Safari").is_dir()

# 4. rerandomize --check
rr_chk = subprocess.run([str(bin_path), "rerandomize", "--check"], check=True, capture_output=True, text=True)
assert f"current={old_name}" in rr_chk.stdout and "dual-container" in rr_chk.stdout, rr_chk.stdout

# 5. rerandomize apply with explicit valid name
rr_run = subprocess.run([str(bin_path), "rerandomize", "--name", new_name], check=True, capture_output=True, text=True)
assert f"rerandomized: {old_name} -> {new_name}" in rr_run.stdout, rr_run.stdout
new_prim = apps_dir / new_name
new_sec = ag_dir / new_name
assert new_prim.is_dir() and not prim.exists()
assert new_sec.is_dir() and not sec.exists()
assert os.readlink(new_prim / "private/var") == f"{ag_dir}/{new_name}/var"
assert os.readlink(new_sec / ".jbroot") == f"{apps_dir}/{new_name}"
assert new_name in (new_prim / "etc/dpkg/dpkg.cfg.d/liter8-tweaksign").read_text()
assert old_name not in (new_prim / "etc/dpkg/dpkg.cfg.d/liter8-tweaksign").read_text()

# 6. Refuses invalid name / rootless mode
bad = subprocess.run([str(bin_path), "rerandomize", "--name", ".jbroot-0123456789ABCDEE"], capture_output=True)
assert bad.returncode != 0

print("PASS: all l8roothide host self-tests passed")
PY
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
if ! grep -q "Link Identity Editor" "$SANDBOX/ldid.txt"; then
    LDID=$(command -v ldid || true)
    [ -n "$LDID" ] || { echo "[!] ldid not found" >&2; exit 1; }
fi

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -std=c99 -O2 -Wall -Wextra -Werror \
        -I../common -I../launchdhook \
        l8roothide.c -o "l8roothide_$arch"
done

lipo -create l8roothide_arm64 l8roothide_arm64e -output l8roothide
rm -f l8roothide_arm64 l8roothide_arm64e

"$LDID" -S -Icom.liter8.l8roothide -Cadhoc l8roothide

archs=$(lipo -archs l8roothide)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    if otool -arch "$arch" -L l8roothide | grep -qE 'Foundation|CoreFoundation|UIKit'; then
        echo "[!] l8roothide ($arch) must remain pure C" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8roothide)" ] \
    || { echo "[!] l8roothide carries entitlements" >&2; exit 1; }
codesign -dv l8roothide > "$SANDBOX/cs.txt" 2>&1
grep -q 'flags=0x2(adhoc)' "$SANDBOX/cs.txt" \
    || { echo "[!] l8roothide is not ad-hoc signed" >&2; exit 1; }
codesign -v l8roothide

echo "[+] l8roothide ($archs)  $(wc -c < l8roothide | tr -d ' ') bytes"
