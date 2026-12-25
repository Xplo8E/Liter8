#!/bin/sh
# Build universal arm64+arm64e l8roothide (System-volume RootHide status,
# varclean, and rerandomize helper, ad-hoc flags=0x2, signed with
# platform-application, no-container, AppBundles, and AppDataContainers) and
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
(var_root / "mobile/Library/Caches/com.opa334.TrollStoreLite").mkdir(parents=True)
(var_root / "mobile/Library/Caches/wiki.qaq.iGhostVT").mkdir(parents=True)
(var_root / "mobile/Library/Caches/wiki.qaq.irisin").mkdir(parents=True)
(var_root / "mobile/Library/Saved Application State/com.opa334.TrollStoreLite.savedState").mkdir(parents=True)
(var_root / "mobile/Library/Saved Application State/wiki.qaq.iGhostVT.savedState").mkdir(parents=True)
(var_root / "mobile/Library/Saved Application State/wiki.qaq.irisin.savedState").mkdir(parents=True)
(var_root / "mobile/Library/Saved Application State/com.apple.mobilesafari.savedState").mkdir(parents=True)
(var_root / "mobile/Library/SplashBoard/Snapshots/com.opa334.TrollStoreLite").mkdir(parents=True)
(var_root / "mobile/Library/SplashBoard/Snapshots/wiki.qaq.iGhostVT").mkdir(parents=True)
(var_root / "mobile/Library/SplashBoard/Snapshots/wiki.qaq.irisin").mkdir(parents=True)
(var_root / "mobile/Library/SplashBoard/Snapshots/com.apple.Preferences").mkdir(parents=True)
(var_root / "mobile/Library/Preferences").mkdir(parents=True)
(var_root / "mobile/Library/Preferences/com.opa334.TrollStoreLite.plist").write_text("TSL")
(var_root / "mobile/Library/Preferences/wiki.qaq.iGhostVT.plist").write_text("IGV")
(var_root / "mobile/Library/Preferences/wiki.qaq.irisin.plist").write_text("IRI")
(var_root / "mobile/Documents").mkdir(parents=True)
(var_root / "mobile/Documents/wiki.qaq.irisin").write_text("IRIDOC")
(var_root / "mobile/Library/WebKit/wiki.qaq.irisin").mkdir(parents=True)
(var_root / "mobile/Library/HTTPStorages/wiki.qaq.irisin").mkdir(parents=True)
(var_root / "mobile/Library/Preferences/com.apple.Preferences.plist").write_text("KEEP_PREFS")
(var_root / "mobile/Library/Preferences/com.liter8.passcode.db").write_text("KEEP_PASSCODE")
(var_root / "mobile/log.txt").write_text("TRACE")
(tmp_dir / "sbext.token").write_text("KEEP_TOKEN")
(tmp_dir / "cydia.log").write_text("TRACE")

# Dual-container symlinks
os.symlink(f"{ag_dir}/{old_name}/var", prim / "private/var")
os.symlink("private/var", prim / "var")
os.symlink(f"{apps_dir}/{old_name}", sec / ".jbroot")

# Hook config & Irisin LaunchDaemon plist referencing old_name
hook_cfg = prim / "etc/dpkg/dpkg.cfg.d/liter8-tweaksign"
hook_cfg.write_text(f"post-invoke={apps_dir}/{old_name}/usr/libexec/liter8/tweaksign\n")
(prim / "Library/LaunchDaemons").mkdir(parents=True)
(prim / "Library/LaunchDaemons/wiki.qaq.irisind.plist").write_text(
    f"<string>{apps_dir}/{old_name}/usr/libexec/irisind</string>\n"
)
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
for expected_trace in (
    "org.coolstar.SileoStore",
    "cydia.log",
    "log.txt",
    "Caches/com.opa334.TrollStoreLite",
    "Caches/wiki.qaq.iGhostVT",
    "Saved Application State/com.opa334.TrollStoreLite.savedState",
    "Saved Application State/wiki.qaq.iGhostVT.savedState",
    "SplashBoard/Snapshots/com.opa334.TrollStoreLite",
    "SplashBoard/Snapshots/wiki.qaq.iGhostVT",
    "Preferences/com.opa334.TrollStoreLite.plist",
    "Preferences/wiki.qaq.iGhostVT.plist",
    "Caches/wiki.qaq.irisin",
    "Saved Application State/wiki.qaq.irisin.savedState",
    "SplashBoard/Snapshots/wiki.qaq.irisin",
    "Preferences/wiki.qaq.irisin.plist",
    "Documents/wiki.qaq.irisin",
    "WebKit/wiki.qaq.irisin",
    "HTTPStorages/wiki.qaq.irisin",
):
    assert expected_trace in vc_chk.stdout, vc_chk.stdout
for protected_name in (
    "dropbear",
    "jbboot.log",
    "sbext.token",
    "com.apple.Safari",
    "com.apple.mobilesafari",
    "com.apple.Preferences",
    "com.liter8.passcode.db",
):
    assert protected_name not in vc_chk.stdout, vc_chk.stdout
assert (var_root / "mobile/log.txt").exists()
assert (var_root / "mobile/Library/Preferences/com.opa334.TrollStoreLite.plist").exists()
assert (var_root / "mobile/Library/Preferences/wiki.qaq.iGhostVT.plist").exists()

# 3. varclean apply
vc_run = subprocess.run([str(bin_path), "varclean"], check=True, capture_output=True, text=True)
assert "18 cleaned, 0 failed" in vc_run.stdout, vc_run.stdout
assert not (var_root / "mobile/log.txt").exists()
assert not (tmp_dir / "cydia.log").exists()
assert not (var_root / "mobile/Library/Caches/org.coolstar.SileoStore").exists()
for removed_rel in (
    "mobile/Library/Caches/com.opa334.TrollStoreLite",
    "mobile/Library/Caches/wiki.qaq.iGhostVT",
    "mobile/Library/Caches/wiki.qaq.irisin",
    "mobile/Library/Saved Application State/com.opa334.TrollStoreLite.savedState",
    "mobile/Library/Saved Application State/wiki.qaq.iGhostVT.savedState",
    "mobile/Library/Saved Application State/wiki.qaq.irisin.savedState",
    "mobile/Library/SplashBoard/Snapshots/com.opa334.TrollStoreLite",
    "mobile/Library/SplashBoard/Snapshots/wiki.qaq.iGhostVT",
    "mobile/Library/SplashBoard/Snapshots/wiki.qaq.irisin",
    "mobile/Library/Preferences/com.opa334.TrollStoreLite.plist",
    "mobile/Library/Preferences/wiki.qaq.iGhostVT.plist",
    "mobile/Library/Preferences/wiki.qaq.irisin.plist",
    "mobile/Documents/wiki.qaq.irisin",
    "mobile/Library/WebKit/wiki.qaq.irisin",
    "mobile/Library/HTTPStorages/wiki.qaq.irisin",
):
    assert not (var_root / removed_rel).exists(), removed_rel
# Protected Apple + Liter8 paths untouched
assert (var_root / "dropbear/host_key").read_text() == "KEEP"
assert (var_root / "mobile/jbboot.log").read_text() == "KEEP_LOG"
assert (tmp_dir / "sbext.token").read_text() == "KEEP_TOKEN"
assert (var_root / "mobile/Library/Caches/com.apple.Safari").is_dir()
assert (var_root / "mobile/Library/Saved Application State/com.apple.mobilesafari.savedState").is_dir()
assert (var_root / "mobile/Library/SplashBoard/Snapshots/com.apple.Preferences").is_dir()
assert (var_root / "mobile/Library/Preferences/com.apple.Preferences.plist").read_text() == "KEEP_PREFS"
assert (var_root / "mobile/Library/Preferences/com.liter8.passcode.db").read_text() == "KEEP_PASSCODE"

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
assert new_name in (new_prim / "Library/LaunchDaemons/wiki.qaq.irisind.plist").read_text()
assert old_name not in (new_prim / "Library/LaunchDaemons/wiki.qaq.irisind.plist").read_text()

# 6. Refuses invalid name / rootless mode
bad = subprocess.run([str(bin_path), "rerandomize", "--name", ".jbroot-0123456789ABCDEE"], capture_output=True)
assert bad.returncode != 0

# 7. rerandomize with subprocesses enabled: uicache registers RootHide apps (irisin, TrollStoreLite, iGhostVT) and irisin-install bootstraps irisind
third_name = ".jbroot-FEDCBA9876543210"
(new_prim / "Applications/irisin.app").mkdir(parents=True)
(new_prim / "Applications/TrollStoreLite.app").mkdir(parents=True)
(new_prim / "Applications/iGhostVT.app").mkdir(parents=True)
(new_prim / "usr/bin").mkdir(parents=True)
(new_prim / "usr/libexec/liter8").mkdir(parents=True)
trace_log = sandbox / "subproc-trace.log"

fixlinks_stub = new_prim / "usr/libexec/liter8/roothide-fixlinks"
fixlinks_stub.write_text(f"#!/bin/sh\necho 'fixlinks' >> '{trace_log}'\n")
fixlinks_stub.chmod(0o755)

uicache_stub = new_prim / "usr/bin/uicache"
uicache_stub.write_text(f"#!/bin/sh\necho \"uicache:$*\" >> '{trace_log}'\n")
uicache_stub.chmod(0o755)

irisin_install_stub = new_prim / "usr/libexec/irisin-install"
irisin_install_stub.write_text(
    f"#!/bin/sh\npayload=$(cat)\necho \"irisin-install:DISABLE_TWEAKS=$DISABLE_TWEAKS:$payload\" >> '{trace_log}'\n"
)
irisin_install_stub.chmod(0o755)
(new_prim / "Library/LaunchDaemons/wiki.qaq.irisind.plist").chmod(0o644)

bin_sub_path = sandbox / "l8roothide-sub"
subprocess.run([
    "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O2",
    "-DL8_JBROOT_SKIP_UID_CHECK",
    f'-DL8_RH_VAR_ROOT="{var_root}"',
    f'-DL8_RH_TMP_DIR="{tmp_dir}"',
    f'-DL8_JBROOT_APPS_DIR="{apps_dir}"',
    f'-DL8_JBROOT_APPGROUP_DIR="{ag_dir}"',
    f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
    f'-DL8_RH_IOS_APPS_PREFIX="{apps_dir}"',
    f'-DL8_RH_IOS_APPGROUP_PREFIX="{ag_dir}"',
    "-I", str(pathlib.Path("../common").resolve()),
    "-I", str(pathlib.Path("../launchdhook").resolve()),
    "l8roothide.c", "-o", str(bin_sub_path),
], check=True)

rr_sub = subprocess.run([str(bin_sub_path), "rerandomize", "--name", third_name], check=True, capture_output=True, text=True)
assert f"rerandomized: {new_name} -> {third_name}" in rr_sub.stdout, rr_sub.stdout
third_prim = apps_dir / third_name
trace_lines = trace_log.read_text().splitlines()
assert "fixlinks" in trace_lines, trace_lines
assert f"uicache:-p {third_prim}/Applications/irisin.app" in trace_lines, trace_lines
assert f"uicache:-p {third_prim}/Applications/TrollStoreLite.app" in trace_lines, trace_lines
assert f"uicache:-p {third_prim}/Applications/iGhostVT.app" in trace_lines, trace_lines
assert 'irisin-install:DISABLE_TWEAKS=1:{"bootstrapIrisinDaemon":{}}' in trace_lines, trace_lines

# Fail-soft when irisin-install exits non-zero or is an untrusted symlink
trace_log.unlink()
(third_prim / "usr/libexec/irisin-install").write_text("#!/bin/sh\nexit 7\n")
(third_prim / "usr/libexec/irisin-install").chmod(0o755)
fourth_name = ".jbroot-1020304050607000"
rr_failsoft = subprocess.run([str(bin_sub_path), "rerandomize", "--name", fourth_name], check=True, capture_output=True, text=True)
assert "irisin-install daemon re-bootstrap failed (non-fatal)" in rr_failsoft.stderr, rr_failsoft.stderr

fourth_prim = apps_dir / fourth_name
(fourth_prim / "usr/libexec/irisin-install").unlink()
(fourth_prim / "usr/libexec/irisin-install").symlink_to("/bin/echo")
fifth_name = ".jbroot-8070605040302090"
rr_untrusted = subprocess.run([str(bin_sub_path), "rerandomize", "--name", fifth_name], check=True, capture_output=True, text=True)
assert "untrusted" in rr_untrusted.stderr and "skipping irisind re-bootstrap" in rr_untrusted.stderr, rr_untrusted.stderr

# 8. fixlinks-sync: stamp caching, --force, DISABLE_TWEAKS=1, flock deferral, failure handling, symlink refusal
import fcntl
fifth_prim = apps_dir / fifth_name
dpkg_dir = fifth_prim / "var/lib/dpkg"
dpkg_dir.mkdir(parents=True)
status_file = dpkg_dir / "status"
status_file.write_text("Package: wiki.qaq.umbra.patcher\nStatus: install ok installed\n")
lock_file = dpkg_dir / "lock"
lock_file.write_text("")
stamp_file = fifth_prim / "var/lib/liter8-fixlinks.stamp"
sync_log = sandbox / "fixlinks-sync.log"
ts_stub = fifth_prim / "usr/libexec/liter8/tweaksign"
fixlinks_stub = fifth_prim / "usr/libexec/liter8/roothide-fixlinks"
fixlinks_stub.write_text(f"echo \"fixlinks:DISABLE_TWEAKS=$DISABLE_TWEAKS\" >> '{sync_log}'\n")
fixlinks_stub.chmod(0o755)
ts_stub.write_text(f"echo \"tweaksign:DISABLE_TWEAKS=$DISABLE_TWEAKS\" >> '{sync_log}'\n")
ts_stub.chmod(0o755)

bin_sync_path = sandbox / "l8roothide-sync"
subprocess.run([
    "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O2",
    "-DL8_JBROOT_SKIP_UID_CHECK",
    "-DL8_RH_LOCK_RETRIES=1",
    "-DL8_RH_LOCK_WAIT_US=1000u",
    f'-DL8_RH_VAR_ROOT="{var_root}"',
    f'-DL8_RH_TMP_DIR="{tmp_dir}"',
    f'-DL8_JBROOT_APPS_DIR="{apps_dir}"',
    f'-DL8_JBROOT_APPGROUP_DIR="{ag_dir}"',
    f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
    f'-DL8_RH_IOS_APPS_PREFIX="{apps_dir}"',
    f'-DL8_RH_IOS_APPGROUP_PREFIX="{ag_dir}"',
    "-I", str(pathlib.Path("../common").resolve()),
    "-I", str(pathlib.Path("../launchdhook").resolve()),
    "l8roothide.c", "-o", str(bin_sync_path),
], check=True)

# First run executes both hooks and creates stamp
r_sync1 = subprocess.run([str(bin_sync_path), "fixlinks-sync"], check=True, capture_output=True, text=True)
assert sync_log.read_text().splitlines() == [
    "fixlinks:DISABLE_TWEAKS=1",
    "tweaksign:DISABLE_TWEAKS=1",
], sync_log.read_text()
assert stamp_file.is_file()

# Second run with unchanged status is a no-op
sync_log.write_text("")
r_sync2 = subprocess.run([str(bin_sync_path), "fixlinks-sync"], check=True, capture_output=True, text=True)
assert sync_log.read_text() == "", sync_log.read_text()

# --force runs even when stamp matches
r_sync_force = subprocess.run([str(bin_sync_path), "fixlinks-sync", "--force"], check=True, capture_output=True, text=True)
assert sync_log.read_text().splitlines() == [
    "fixlinks:DISABLE_TWEAKS=1",
    "tweaksign:DISABLE_TWEAKS=1",
], sync_log.read_text()

# Exclusive dpkg lock held -> defers cleanly without running hooks or updating stamp
sync_log.write_text("")
old_stamp = stamp_file.read_text()
status_file.write_text("Package: wiki.qaq.umbra.patcher\nStatus: install ok installed\nVersion: 3.0-2\n")
with open(lock_file, "r+") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    r_busy = subprocess.run([str(bin_sync_path), "fixlinks-sync"], check=True, capture_output=True, text=True)
    assert "deferring" in r_busy.stderr, r_busy.stderr
    assert sync_log.read_text() == ""
    assert stamp_file.read_text() == old_stamp

# Failure in tweaksign exits non-zero and does NOT advance stamp
ts_stub.write_text("exit 1\n")
r_fail = subprocess.run([str(bin_sync_path), "fixlinks-sync"], capture_output=True, text=True)
assert r_fail.returncode != 0
assert stamp_file.read_text() == old_stamp

# Symlinked tweaksign fails closed
ts_stub.unlink()
ts_stub.symlink_to("/bin/true")
r_sym = subprocess.run([str(bin_sync_path), "fixlinks-sync"], capture_output=True, text=True)
assert r_sym.returncode != 0
assert "untrusted" in r_sym.stderr, r_sym.stderr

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
[ -f l8roothide.entitlements ] || { echo "[!] l8roothide.entitlements missing" >&2; exit 1; }
plutil -lint l8roothide.entitlements >/dev/null \
    || { echo "[!] l8roothide.entitlements failed plutil lint" >&2; exit 1; }

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -std=c99 -O2 -Wall -Wextra -Werror \
        -I../common -I../launchdhook \
        l8roothide.c -o "l8roothide_$arch"
done

lipo -create l8roothide_arm64 l8roothide_arm64e -output l8roothide
rm -f l8roothide_arm64 l8roothide_arm64e

"$LDID" -Sl8roothide.entitlements -Icom.liter8.l8roothide -Cadhoc l8roothide

archs=$(lipo -archs l8roothide)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    if otool -arch "$arch" -L l8roothide | grep -qE 'Foundation|CoreFoundation|UIKit'; then
        echo "[!] l8roothide ($arch) must remain pure C" >&2
        exit 1
    fi
    if otool -arch "$arch" -l l8roothide | grep -q '__interpose'; then
        echo "[!] l8roothide ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    lipo -thin "$arch" l8roothide -output "$SANDBOX/l8roothide.$arch"
    slice_ents=$("$LDID" -e "$SANDBOX/l8roothide.$arch")
    slice_compact=$(printf '%s' "$slice_ents" | tr -d ' \t\r\n')
    for key in \
        platform-application \
        com.apple.private.security.no-container \
        com.apple.private.security.storage.AppBundles \
        com.apple.private.security.storage.AppDataContainers; do
        printf '%s' "$slice_compact" | grep -qF "<key>${key}</key><true/>" \
            || { echo "[!] l8roothide ($arch) missing ${key} entitlement" >&2; exit 1; }
    done
    for forbidden in get-task-allow task_for_pid-allow com.apple.private.security.no-sandbox; do
        if printf '%s\n' "$slice_ents" | grep -qF "$forbidden"; then
            echo "[!] l8roothide ($arch) unexpectedly carries $forbidden" >&2
            exit 1
        fi
    done
done

codesign -dv l8roothide > "$SANDBOX/cs.txt" 2>&1
grep -q 'flags=0x2(adhoc)' "$SANDBOX/cs.txt" \
    || { echo "[!] l8roothide is not ad-hoc signed" >&2; exit 1; }
grep -q '^Identifier=com\.liter8\.l8roothide$' "$SANDBOX/cs.txt" \
    || { echo "[!] l8roothide missing expected identifier" >&2; exit 1; }
codesign -v l8roothide

echo "[+] l8roothide ($archs)  $(wc -c < l8roothide | tr -d ' ') bytes"
