#!/usr/bin/env bash
#
# Source-level structural assertions for l8reboot and l8rebootui provisioning,
# payload build, Makefile integration, and finalize wiring
# (device/fetch_payloads.sh, device/sshrd_provision.sh, device/finalize.sh,
# Makefile, .gitignore).
#
# EVIDENCE SCOPE: Source-level structural evidence ONLY (shell syntax checks
# and static contract assertions). This script does NOT execute provisioning on
# hardware or verify on-device reboot3(RB2_USERREBOOT) behavior.
#
# Note on syntax checks: device/finalize.sh has #!/bin/zsh and uses zsh arrays
# and parameter flags, so it is syntax-checked with `zsh -n` while the four
# #!/bin/sh scripts are syntax-checked with `sh -n`.
#
#   bash Tests/l8reboot-provision-assert.sh

set -u

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GITIGNORE="$ROOT/.gitignore"
FETCH="$ROOT/device/fetch_payloads.sh"
PROVISION="$ROOT/device/sshrd_provision.sh"
FINALIZE="$ROOT/device/finalize.sh"
BUILD_SH="$ROOT/device/reboot/build.sh"
WRAPPER="$ROOT/device/reboot/l8reboot-wrapper.sh"
REBOOTUI_BUILD_SH="$ROOT/device/rebootui/build.sh"
MAKEFILE="$ROOT/Makefile"

pass=0
fail=0
ok()  { printf '  [+] %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '  [!] %s\n' "$1"; fail=$((fail + 1)); }

assert_syntax() {
    local shell_bin=$1 file=$2 desc=$3 err
    if err=$("$shell_bin" -n "$file" 2>&1); then
        ok "$desc"
    else
        bad "$desc ($shell_bin -n failed: $err)"
    fi
}

assert_file_contains() {
    local file=$1 needle=$2 desc=$3
    if grep -qF -- "$needle" "$file"; then
        ok "$desc"
    else
        bad "$desc (missing '$needle')"
    fi
}

assert_text_contains() {
    local text=$1 needle=$2 desc=$3
    if printf '%s\n' "$text" | grep -qF -- "$needle"; then
        ok "$desc"
    else
        bad "$desc (missing '$needle')"
    fi
}

extract_section() {
    local file=$1 start_marker=$2 end_marker=$3
    awk -v start="$start_marker" -v end="$end_marker" '
        index($0, start) { capture = 1 }
        capture { print }
        capture && end != "" && index($0, end) && !index($0, start) { exit }
    ' "$file"
}

printf '%s\n' "== l8reboot provisioning/finalize structural checks (source-level structural evidence only; not hardware verification) =="

printf '\n%s\n' "== syntax checks =="
assert_syntax sh  "$FETCH"    "sh -n device/fetch_payloads.sh"
assert_syntax sh  "$PROVISION" "sh -n device/sshrd_provision.sh"
if [[ "$(head -n1 "$FINALIZE")" == "#!/bin/zsh" ]]; then
    ok "device/finalize.sh declares #!/bin/zsh"
else
    bad "device/finalize.sh unexpected shebang: $(head -n1 "$FINALIZE")"
fi
assert_syntax zsh "$FINALIZE" "zsh -n device/finalize.sh"
assert_syntax sh  "$BUILD_SH" "sh -n device/reboot/build.sh"
assert_syntax sh  "$WRAPPER"  "sh -n device/reboot/l8reboot-wrapper.sh"
assert_syntax sh  "$REBOOTUI_BUILD_SH" "sh -n device/rebootui/build.sh"

printf '\n%s\n' "== .gitignore =="
assert_file_contains "$GITIGNORE" "device/reboot/l8reboot" ".gitignore ignores built device/reboot/l8reboot"
assert_file_contains "$GITIGNORE" "device/rebootui/l8rebootui.dylib" ".gitignore ignores built device/rebootui/l8rebootui.dylib"

printf '\n%s\n' "== device/fetch_payloads.sh =="
FETCH_HELPERS=$(extract_section "$FETCH" "if wants helpers; then" "# -------------------------------------------------------------- debugserver")
assert_text_contains "$FETCH_HELPERS" "cd reboot && ./build.sh" "fetch_payloads.sh builds reboot/l8reboot inside helpers"
assert_text_contains "$FETCH_HELPERS" "[ -f reboot/l8reboot ]" "fetch_payloads.sh verifies reboot/l8reboot exists"
assert_text_contains "$FETCH_HELPERS" "flags=0x2(adhoc)" "fetch_payloads.sh verifies reboot/l8reboot is ad-hoc signed"
assert_text_contains "$FETCH_HELPERS" "codesign -v reboot/l8reboot" "fetch_payloads.sh verifies reboot/l8reboot with codesign -v"
assert_file_contains "$FETCH" "reboot/l8reboot" "fetch_payloads.sh summary lists reboot/l8reboot"
FETCH_TWEAKS=$(extract_section "$FETCH" 'if [ "$EK_FETCHED" = 1 ]; then' "# ------------------------------------------------------------------ pairing")
assert_text_contains "$FETCH_TWEAKS" "cd rebootui && ./build.sh" "fetch_payloads.sh builds rebootui/l8rebootui inside EK_FETCHED tweaks block"
assert_text_contains "$FETCH_TWEAKS" "rebootui/l8rebootui" "fetch_payloads.sh stages rebootui/l8rebootui inside tweaks loop"
assert_text_contains "$FETCH_TWEAKS" 'cp "$tweak.dylib" "$STAGE/TweakInject/$name.dylib"' "fetch_payloads.sh stages tweak dylibs into TweakInject"
assert_text_contains "$FETCH_TWEAKS" 'cp "$tweak.plist" "$STAGE/TweakInject/$name.plist"' "fetch_payloads.sh stages tweak plists into TweakInject"
assert_text_contains "$FETCH_TWEAKS" 'plutil -lint "$STAGE/TweakInject/$name.plist"' "fetch_payloads.sh lints staged TweakInject plists"
assert_text_contains "$FETCH_TWEAKS" 'otool -D "$STAGE/TweakInject/$name.dylib"' "fetch_payloads.sh checks install_name on staged TweakInject dylibs"
assert_text_contains "$FETCH_TWEAKS" 'grep -qx "/var/jb/usr/lib/TweakInject/$name.dylib"' "fetch_payloads.sh requires /var/jb/usr/lib/TweakInject install_name"
assert_text_contains "$FETCH_TWEAKS" 'grep -qx "@rpath/$name.dylib"' "fetch_payloads.sh requires @rpath install_name in roothide mode"
assert_file_contains "$FETCH" '$OUT/tweaks/TweakInject/l8rebootui.dylib' "fetch_payloads.sh summary lists l8rebootui.dylib"

printf '\n%s\n' "== device/sshrd_provision.sh (TWEAK_SET / l8rebootui) =="
PROV_TWEAK_SET=$(extract_section "$PROVISION" 'TWEAK_SET="' '# Split one table entry')
assert_text_contains "$PROV_TWEAK_SET" "payload/tweaks/TweakInject/l8rebootui.dylib:/mnt2/jb/usr/lib/TweakInject/l8rebootui.dylib:0755:-" "rootless TWEAK_SET includes l8rebootui.dylib with mode 0755"
assert_text_contains "$PROV_TWEAK_SET" "payload/tweaks/TweakInject/l8rebootui.plist:/mnt2/jb/usr/lib/TweakInject/l8rebootui.plist:0644:-" "rootless TWEAK_SET includes l8rebootui.plist with mode 0644"
assert_text_contains "$PROV_TWEAK_SET" '$PAYLOAD_DIR/tweaks/TweakInject/l8rebootui.dylib:$JBROOT/usr/lib/TweakInject/l8rebootui.dylib:0755:-' "roothide TWEAK_SET includes l8rebootui.dylib with mode 0755"
assert_text_contains "$PROV_TWEAK_SET" '$PAYLOAD_DIR/tweaks/TweakInject/l8rebootui.plist:$JBROOT/usr/lib/TweakInject/l8rebootui.plist:0644:-' "roothide TWEAK_SET includes l8rebootui.plist with mode 0644"
PROV_TWEAKS=$(extract_section "$PROVISION" "# ------------------------------------------------------------------ tweaks" "# ------------------------------------------------------------------- cache")
assert_text_contains "$PROV_TWEAKS" 'for entry in $TWEAK_SET; do' "tweaks preflight and install iterate TWEAK_SET"
assert_text_contains "$PROV_TWEAKS" '*.dylib|*/l8sepbag' "tweaks preflight verifies every TWEAK_SET dylib signature/slices"
assert_text_contains "$PROV_TWEAKS" 'shasum -a 256 payload/.work/tweak.readback' "tweaks install verifies readback hash"

printf '\n%s\n' "== device/sshrd_provision.sh (jbtools install + pin) =="
PROV_JBTOOLS=$(extract_section "$PROVISION" "# ----------------------------------------------------------------- jbtools" "# ----------------------------------------------------------------- logging")
assert_text_contains "$PROV_JBTOOLS" "reboot/l8reboot" "jbtools requires reboot/l8reboot"
assert_text_contains "$PROV_JBTOOLS" "/mnt1/usr/local/bin/l8reboot.usbl8r-new" "jbtools stages l8reboot to .usbl8r-new"
assert_text_contains "$PROV_JBTOOLS" "payload/.work/l8reboot.staged" "jbtools reads back staged l8reboot before move"
assert_text_contains "$PROV_JBTOOLS" "codesign -v payload/.work/l8reboot.staged" "jbtools verifies staged l8reboot with codesign -v"
assert_text_contains "$PROV_JBTOOLS" "chmod 0755 /mnt1/usr/local/bin/l8reboot.usbl8r-new" "jbtools sets mode 0755 on staged l8reboot"
assert_text_contains "$PROV_JBTOOLS" "mv -f /mnt1/usr/local/bin/l8reboot.usbl8r-new /mnt1/usr/local/bin/l8reboot" "jbtools atomically moves staged l8reboot into /mnt1/usr/local/bin/l8reboot"
assert_text_contains "$PROV_JBTOOLS" "payload/.work/l8reboot.readback" "jbtools reads back active /mnt1/usr/local/bin/l8reboot"
assert_text_contains "$PROV_JBTOOLS" "codesign -v payload/.work/l8reboot.readback" "jbtools verifies active l8reboot readback with codesign -v"
assert_text_contains "$PROV_JBTOOLS" "chmod 0700 /mnt2/root/.liter8" "jbtools secures /mnt2/root/.liter8 at mode 0700"
assert_text_contains "$PROV_JBTOOLS" "/mnt2/root/.liter8/l8reboot.sha256.usbl8r-new" "jbtools stages l8reboot.sha256 atomically"
assert_text_contains "$PROV_JBTOOLS" "chmod 0600 /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new" "jbtools sets mode 0600 on l8reboot.sha256"
assert_text_contains "$PROV_JBTOOLS" "mv -f /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new /mnt2/root/.liter8/l8reboot.sha256" "jbtools atomically moves l8reboot.sha256 into place"
assert_text_contains "$PROV_JBTOOLS" "l8reboot.sha256.readback" "jbtools reads back and compares l8reboot.sha256"

printf '\n%s\n' "== device/sshrd_provision.sh (verify / --check) =="
PROV_VERIFY=$(extract_section "$PROVISION" "# ------------------------------------------------------------------ verify" "")
assert_text_contains "$PROV_VERIFY" "/mnt1/usr/local/bin/l8reboot" "verify checks /mnt1/usr/local/bin/l8reboot"
assert_text_contains "$PROV_VERIFY" "payload/.work/verify.l8reboot" "verify reads back /mnt1/usr/local/bin/l8reboot"
assert_text_contains "$PROV_VERIFY" "codesign -v payload/.work/verify.l8reboot" "verify checks l8reboot signature with codesign -v"
assert_text_contains "$PROV_VERIFY" "/mnt2/root/.liter8/l8reboot.sha256" "verify checks /mnt2/root/.liter8/l8reboot.sha256"
assert_text_contains "$PROV_VERIFY" "ls -ln" "verify checks l8reboot.sha256 mode/uid with ls -ln"
assert_text_contains "$PROV_VERIFY" "-rw-------" "verify requires 0600 mode on l8reboot.sha256"
assert_text_contains "$PROV_VERIFY" "payload/.work/verify.l8reboot.sha256" "verify reads back l8reboot.sha256"
assert_text_contains "$PROV_VERIFY" 'note "l8reboot System"' "verify reports l8reboot System via note()"
assert_text_contains "$PROV_VERIFY" 'note "l8reboot pin"' "verify reports l8reboot pin via note()"
assert_text_contains "$PROV_VERIFY" 'for entry in $TWEAK_SET; do' "verify / --check iterates TWEAK_SET"
assert_text_contains "$PROV_VERIFY" 'tweak_entry_fault "$entry"' "verify / --check validates TWEAK_SET entries via tweak_entry_fault"
assert_text_contains "$PROV_VERIFY" 'note "tweak loader set" "$tweak_state"' "verify / --check reports TWEAK_SET state via note()"

printf '\n%s\n' "== device/finalize.sh =="
FINALIZE_WRAPPER=$(extract_section "$FINALIZE" 'say "userspace reboot wrapper"' "# Injection is on by default:")
assert_text_contains "$FINALIZE_WRAPPER" "reboot/l8reboot-wrapper.sh" "finalize.sh locates bundled reboot/l8reboot-wrapper.sh"
assert_text_contains "$FINALIZE_WRAPPER" 'shasum -a 256 "$L8REBOOT_WRAPPER_SRC"' "finalize.sh computes host SHA-256 of wrapper"
assert_text_contains "$FINALIZE_WRAPPER" "/var/jb/usr/bin/l8reboot" "finalize.sh targets /var/jb/usr/bin/l8reboot"
assert_text_contains "$FINALIZE_WRAPPER" "chown 0:0" "finalize.sh sets root ownership on wrapper"
assert_text_contains "$FINALIZE_WRAPPER" "chmod 0755" "finalize.sh sets mode 0755 on wrapper"
assert_text_contains "$FINALIZE_WRAPPER" "mv -f" "finalize.sh installs wrapper atomically"
assert_text_contains "$FINALIZE_WRAPPER" "-rwxr-xr-x" "finalize.sh verifies mode 0755 on readback/--check"
assert_text_contains "$FINALIZE_WRAPPER" 'FINALIZE_INCOMPLETE=1' "finalize.sh fails closed in --check on mismatch/absence"
assert_text_contains "$FINALIZE_WRAPPER" 'l8reboot_wrapper_installed' "finalize.sh verifies readback after install"

printf '\n%s\n' "== Makefile =="
MAKEFILE_INTEGRATION=$(extract_section "$MAKEFILE" "integration:" "check:")
assert_text_contains "$MAKEFILE_INTEGRATION" "python3 Tests/l8reboot-tests.py" "Makefile integration runs l8reboot-tests.py"
assert_text_contains "$MAKEFILE_INTEGRATION" "python3 Tests/pfwatch-reboot-watch-tests.py" "Makefile integration runs pfwatch-reboot-watch-tests.py"
assert_text_contains "$MAKEFILE_INTEGRATION" "python3 Tests/l8rebootui-tests.py" "Makefile integration runs l8rebootui-tests.py"
assert_text_contains "$MAKEFILE_INTEGRATION" "bash Tests/l8reboot-provision-assert.sh" "Makefile integration runs l8reboot-provision-assert.sh"

printf '\n%s\n' "NOTE: These checks verify script syntax and source-level wiring only; hardware reboot3 behavior remains unverified."
printf '%s\n' "$pass passed, $fail failed"
(( fail == 0 ))
