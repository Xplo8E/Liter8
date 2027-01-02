#!/bin/zsh
#
# Assert the CLI's observable contract. Written after a custom entry point broke
# every --help while the exit-code diff still looked plausible, so help is
# asserted on content, not just on exit status.
#
#   ./cli_assert.sh <path-to-liter8>

set -u
BIN=${1:?usage: cli_assert.sh <liter8>}
# Firmware binaries are not committed, so the checks that need one are skipped
# when it is absent. Pass them to exercise those too:
#
#   MACHO=<a Mach-O payload> KERNEL=<a kernelcache> IM4P=<an .im4p> ./cli_assert.sh <liter8>
#
# Everything about help, option scoping and error wording runs without them.
KC=${MACHO:-}
KERNEL=${KERNEL:-}
IM4P=${IM4P:-}

pass=0; fail=0; skipped=0
ok()   { print -r -- "  [+] $1"; ((pass++)) }
bad()  { print -r -- "  [!] $1"; ((fail++)) }
skip() { print -r -- "  [=] $1 (no fixture)"; ((skipped++)) }

# Skip rather than fail when the fixture a check needs is not present.
have() { [[ -n "$1" && -f "$1" ]] }

# expect_ok <desc> <args...>
expect_ok() {
    local desc=$1; shift
    "$BIN" "$@" >/tmp/.a_out 2>/tmp/.a_err
    local rc=$?
    (( rc == 0 )) && ok "$desc" || bad "$desc (exit $rc: $(head -1 /tmp/.a_err))"
}

# expect_fail <desc> <args...>   any non-zero
expect_fail() {
    local desc=$1; shift
    "$BIN" "$@" >/tmp/.a_out 2>/tmp/.a_err
    local rc=$?
    (( rc != 0 )) && ok "$desc" || bad "$desc (expected failure, got 0)"
}

# expect_help <desc> <must-contain> <args...>
# Help must exit 0, reach stdout, and name the scope it is describing.
expect_help() {
    local desc=$1 needle=$2; shift 2
    "$BIN" "$@" >/tmp/.a_out 2>/tmp/.a_err
    local rc=$?
    if (( rc != 0 )); then
        bad "$desc (exit $rc)"; return
    fi
    if [[ ! -s /tmp/.a_out ]]; then
        bad "$desc (nothing on stdout; stderr: $(head -1 /tmp/.a_err))"; return
    fi
    if ! grep -qF -- "$needle" /tmp/.a_out; then
        bad "$desc (stdout missing '$needle')"; return
    fi
    # A leaked internal error is the specific failure this script exists to catch.
    if grep -qiE "CommandError|ParserError|helpRequested" /tmp/.a_out /tmp/.a_err; then
        bad "$desc (leaked an internal ArgumentParser error)"; return
    fi
    ok "$desc"
}

# expect_no_match <desc> <needle> <args...>
# For checks where the command is expected to fail later anyway, and all that
# matters is that it did NOT fail at the parsing layer.
expect_no_match() {
    local desc=$1 needle=$2; shift 2
    "$BIN" "$@" >/tmp/.a_out 2>/tmp/.a_err
    if grep -qF -- "$needle" /tmp/.a_out /tmp/.a_err; then
        bad "$desc (parser rejected it)"
    else ok "$desc"; fi
}

# expect_contains <desc> <needle> <args...>  (stdout or stderr)
expect_contains() {
    local desc=$1 needle=$2; shift 2
    "$BIN" "$@" >/tmp/.a_out 2>/tmp/.a_err
    if grep -qF -- "$needle" /tmp/.a_out /tmp/.a_err; then ok "$desc"
    else bad "$desc (missing '$needle')"; fi
}

print -r -- "== help is scoped and clean =="
expect_help "liter8 --help lists subcommands"        "SUBCOMMANDS:" --help
expect_help "liter8 -h works"                        "SUBCOMMANDS:" -h
expect_help "fw --help lists fw actions"             "setup-debugger" fw --help
expect_help "fw -h works"                            "setup-debugger" fw -h
expect_help "fw boot --help names --irecovery"       "--irecovery" fw boot --help
expect_help "fw boot --help names --fresh-ticket"    "--fresh-ticket" fw boot --help
expect_help "fw boot --help names --serial"          "--serial" fw boot --help
expect_help "fw get-rd --help names --serial"        "--serial" fw get-rd --help
expect_help "fw get-rd --help names boot-rd"         "boot-rd" fw get-rd --help
expect_help "fw boot-rd --help names TSS"            "TSS" fw boot-rd --help
expect_help "fw boot-rd --help names --serial"       "--serial" fw boot-rd --help
expect_help "fw provision --help names --rootfs"     "--rootfs" fw provision --help
expect_help "fw provision --help names --with-sep"   "--with-sep" fw provision --help
expect_help "fw finalize --help names --with-sep"    "--with-sep" fw finalize --help
expect_help "fw bootstrap --help names --jb-mode"    "--jb-mode" fw bootstrap --help
expect_help "fw provision --help names --jb-mode"    "--jb-mode" fw provision --help
expect_help "fw finalize --help names --jb-mode"     "--jb-mode" fw finalize --help
expect_help "fw setup-shell --help names --jb-mode"  "--jb-mode" fw setup-shell --help
expect_help "fw setup-debugger --help names --jb-mode" "--jb-mode" fw setup-debugger --help
expect_help "fw userspace-reboot --help names --jb-mode" "--jb-mode" fw userspace-reboot --help
expect_help "fw hybrid-provision --help names --jb-mode" "--jb-mode" fw hybrid-provision --help
expect_help "fw bootstrap --help names --pkg-manager"        "--pkg-manager" fw bootstrap --help
expect_help "fw provision --help names --pkg-manager"        "--pkg-manager" fw provision --help
expect_help "fw finalize --help names --pkg-manager"         "--pkg-manager" fw finalize --help
expect_help "fw hybrid-provision --help names --pkg-manager" "--pkg-manager" fw hybrid-provision --help
expect_help "fw prepare --help names --file"         "--file" fw prepare --help
expect_help "fw setup-debugger --help names --check" "--check" fw setup-debugger --help
expect_help "fw --help lists userspace-reboot"        "userspace-reboot" fw --help
expect_help "fw -h lists userspace-reboot"           "userspace-reboot" fw -h
expect_help "fw userspace-reboot --help names --check" "--check" fw userspace-reboot --help
expect_help "fw userspace-reboot --help explains fw boot" "fw boot" fw userspace-reboot --help
expect_help "resolve --help names <component>"       "component" resolve --help
expect_help "apply --help names --records-out"       "--records-out" apply --help
expect_help "inspect --help lists the modes"         "pattern-at" inspect --help
expect_help "im4p --help lists subcommands"          "repack" im4p --help
expect_help "img4 --help lists subcommands"          "extract-manifest" img4 --help
expect_help "img4 --help lists assert-nonce"         "assert-nonce" img4 --help
expect_help "fixture --help names --component-name"  "--component-name" fixture --help
expect_help "survey --help names --guards"           "--guards" survey --help
expect_help "survey --help names --board"           "--board" survey --help
expect_help "verify --help names manifest"           "manifest" verify --help
expect_help "setup --help names --resource-dir"      "--resource-dir" setup --help
expect_help "preflight --help works"                 "OVERVIEW" preflight --help
expect_help "profiles --help works"                  "OVERVIEW" profiles --help
expect_help "hybrid-profiles --help works"           "hybrid" hybrid-profiles --help
expect_help "acm-probe --help works"                 "signature-variant" acm-probe --help
expect_help "fw actions --help works"                "OVERVIEW" fw actions --help
expect_help "fw make-cfw --help names --serial"      "--serial" fw make-cfw --help
expect_help "fw get-boot --help names --demote-ap"  "--demote-ap" fw get-boot --help
expect_help "fw get-boot --help names --tfp0"       "--tfp0" fw get-boot --help
expect_help "fw get-boot --tfp0 help covers iPhone 11" "iPhone 11" fw get-boot --help
expect_help "fw get-boot --tfp0 help covers iPhone XS Max/XS" "iPhone XS Max/XS" fw get-boot --help
expect_help "fw get-boot --tfp0 help covers 22H390" "22H390" fw get-boot --help
expect_help "fw get-boot --help names --with-sep"   "--with-sep" fw get-boot --help
expect_help "fw get-boot --help names --hybrid-ios27" "--hybrid-ios27" fw get-boot --help
expect_help "fw get-boot --help names --fresh-ticket" "--fresh-ticket" fw get-boot --help
expect_help "fw restore-cfw --help names the option" "--idevicerestore" fw restore-cfw --help

print -r -- ""; print -r -- "== help does NOT offer options that do not apply =="
# A false positive here means the old global-usage behaviour is back.
expect_fail "fw boot rejects --rootfs"           fw boot --rootfs /tmp
expect_fail "fw get-rd rejects --ticket"        fw get-rd --ticket /tmp//apticket.im4m
expect_fail "fw boot-rd rejects --ticket"      fw boot-rd --ticket /tmp//apticket.im4m
# Accepted, not merely listed: --serial has to parse as a boot-rd option,
# because boot-rd must express the same literal get-rd built the set with.
expect_ok "fw boot-rd accepts --serial"        fw boot-rd --serial --help
expect_fail "fw boot rejects --check"            fw boot --check
expect_fail "fw make-cfw rejects --check"        fw make-cfw --check
expect_fail "fw boot rejects --idevicerestore"   fw boot --idevicerestore /bin/true
expect_fail "fw prepare rejects --serial"        fw prepare --serial
expect_fail "fw make-cfw rejects --demote-ap"    fw make-cfw --demote-ap
expect_fail "fw boot rejects --demote-ap"        fw boot --demote-ap
expect_fail "fw boot rejects --hybrid-ios27"     fw boot --hybrid-ios27
expect_ok "fw get-boot accepts --hybrid-ios27 --with-sep without --experimental" fw get-boot --hybrid-ios27 --with-sep --help
expect_fail "fw get-boot --hybrid-ios27 requires --with-sep"     fw get-boot --hybrid-ios27 --experimental
expect_fail "fw get-boot --hybrid-ios27 rejects --tfp0"          fw get-boot --hybrid-ios27 --experimental --with-sep --tfp0
expect_fail "fw get-boot rejects --permissive-txm" fw get-boot --permissive-txm

# --keep-baseband and --keep-fdr are gone: keeping the baseband predicates is
# now the only behaviour, and --keep-fdr only ever enabled an FDR recovery that
# was measured not to re-seal. A script still passing either must fail loudly
# rather than be silently ignored, because being ignored is indistinguishable
# from working and the consequence is a CFW with no modem firmware.
expect_fail "fw make-cfw rejects the retired --keep-baseband" fw make-cfw --keep-baseband
expect_fail "fw make-cfw rejects the retired --keep-fdr"      fw make-cfw --keep-fdr
expect_fail "fw prepare rejects --check"         fw prepare --check
expect_fail "fw boot rejects --ticket"           fw boot --ticket /tmp/t
expect_fail "fw boot rejects --sshrd-payload"    fw boot --sshrd-payload /tmp/s
expect_fail "fw get-rd rejects --fresh-ticket"   fw get-rd --fresh-ticket
expect_fail "fw boot-rd rejects --fresh-ticket"  fw boot-rd --fresh-ticket
expect_fail "fw make-cfw rejects --fresh-ticket" fw make-cfw --fresh-ticket
expect_fail "fw get-boot rejects --fresh-ticket with --ticket" fw get-boot --fresh-ticket --ticket /tmp/t
expect_contains "fw get-boot --fresh-ticket --ticket explains why" "cannot be combined with --ticket" fw get-boot --fresh-ticket --ticket /tmp/t
expect_fail "fw boot rejects --serial without --fresh-ticket" fw boot --serial
expect_contains "fw boot --serial without --fresh-ticket explains why" "only valid with --fresh-ticket" fw boot --serial
expect_ok "fw get-boot accepts --with-sep --tfp0"  fw get-boot --with-sep --tfp0 --help
expect_fail "fw boot rejects --with-sep"           fw boot --with-sep
expect_fail "fw prepare rejects --with-sep"        fw prepare --with-sep
expect_fail "fw make-cfw rejects --with-sep"       fw make-cfw --with-sep
expect_fail "fw get-rd rejects --with-sep"         fw get-rd --with-sep
expect_fail "fw restore-cfw rejects --with-sep"    fw restore-cfw --with-sep
expect_fail "fw boot-rd rejects --with-sep"        fw boot-rd --with-sep
expect_fail "fw boot rejects --tfp0"               fw boot --tfp0
expect_fail "fw get-rd rejects --tfp0"             fw get-rd --tfp0
expect_fail "fw restore-cfw rejects --tfp0"        fw restore-cfw --tfp0
expect_fail "fw boot-rd rejects --tfp0"            fw boot-rd --tfp0
expect_ok "fw get-boot accepts --with-sep"         fw get-boot --with-sep --help
expect_ok "fw provision accepts --with-sep"        fw provision --with-sep --help
expect_ok "fw finalize accepts --with-sep"         fw finalize --with-sep --help
expect_ok "fw boot accepts --fresh-ticket --serial" fw boot --fresh-ticket --serial --help
expect_ok "fw get-boot accepts --fresh-ticket"      fw get-boot --fresh-ticket --help
expect_ok "fw userspace-reboot accepts --check"     fw userspace-reboot --check --help
expect_fail "fw userspace-reboot rejects --ticket"  fw userspace-reboot --ticket /tmp/x
expect_contains "fw userspace-reboot --ticket fails at parse time" "Unknown option '--ticket'" fw userspace-reboot --ticket /tmp/x
expect_fail "fw userspace-reboot rejects --serial"  fw userspace-reboot --serial
expect_contains "fw userspace-reboot --serial fails at parse time" "Unknown option '--serial'" fw userspace-reboot --serial
expect_fail "fw userspace-reboot rejects --fresh-ticket" fw userspace-reboot --fresh-ticket
expect_fail "fw userspace-reboot rejects --rootfs"  fw userspace-reboot --rootfs /tmp
expect_ok "fw bootstrap accepts --jb-mode roothide"  fw bootstrap --jb-mode roothide --help
expect_ok "fw provision accepts --jb-mode roothide"  fw provision --jb-mode roothide --help
expect_ok "fw finalize accepts --jb-mode roothide"   fw finalize --jb-mode roothide --help
expect_ok "fw setup-shell accepts --jb-mode roothide" fw setup-shell --jb-mode roothide --help
expect_ok "fw setup-debugger accepts --jb-mode roothide" fw setup-debugger --jb-mode roothide --help
expect_ok "fw userspace-reboot accepts --jb-mode roothide" fw userspace-reboot --jb-mode roothide --help
expect_fail "fw provision rejects invalid --jb-mode" fw provision --jb-mode bogus
expect_contains "fw provision --jb-mode bogus fails at parse time" "is invalid for '--jb-mode" fw provision --jb-mode bogus
expect_fail "fw boot rejects --jb-mode"              fw boot --jb-mode roothide
expect_contains "fw boot --jb-mode fails at parse time" "Unknown option '--jb-mode'" fw boot --jb-mode roothide
expect_fail "fw get-boot rejects --jb-mode"          fw get-boot --jb-mode roothide
expect_fail "fw prepare rejects --jb-mode"           fw prepare --jb-mode roothide
expect_contains "fw prepare --jb-mode fails at parse time" "Unknown option '--jb-mode'" fw prepare --jb-mode roothide
expect_fail "fw make-cfw rejects --jb-mode"          fw make-cfw --jb-mode roothide
expect_fail "fw restore-cfw rejects --jb-mode"       fw restore-cfw --jb-mode roothide
expect_fail "fw get-rd rejects --jb-mode"            fw get-rd --jb-mode roothide
expect_fail "fw boot-rd rejects --jb-mode"           fw boot-rd --jb-mode roothide
expect_fail "fw verify-cfw rejects --jb-mode"        fw verify-cfw --jb-mode roothide
expect_fail "fw prepare-rootfs rejects --jb-mode"    fw prepare-rootfs --jb-mode roothide
expect_fail "fw unmount-rootfs rejects --jb-mode"    fw unmount-rootfs --jb-mode roothide
expect_fail "fw capture-ticket rejects --jb-mode"    fw capture-ticket --jb-mode roothide
expect_ok "fw hybrid-provision accepts --jb-mode roothide"   fw hybrid-provision --jb-mode roothide --help
expect_ok "fw bootstrap accepts --pkg-manager sileo"         fw bootstrap --pkg-manager sileo --help
expect_ok "fw bootstrap accepts --pkg-manager irisin"        fw bootstrap --pkg-manager irisin --help
expect_ok "fw bootstrap accepts --pkg-manager both"          fw bootstrap --pkg-manager both --help
expect_ok "fw provision accepts --pkg-manager irisin"        fw provision --pkg-manager irisin --help
expect_ok "fw finalize accepts --pkg-manager both"           fw finalize --pkg-manager both --help
expect_ok "fw hybrid-provision accepts --pkg-manager irisin" fw hybrid-provision --pkg-manager irisin --help
expect_fail "fw provision rejects invalid --pkg-manager"     fw provision --pkg-manager bogus
expect_contains "fw provision --pkg-manager bogus fails at parse time" "is invalid for '--pkg-manager" fw provision --pkg-manager bogus
expect_fail "fw get-boot rejects --pkg-manager"              fw get-boot --pkg-manager irisin
expect_contains "fw get-boot --pkg-manager fails at parse time" "Unknown option '--pkg-manager'" fw get-boot --pkg-manager irisin
expect_fail "fw boot rejects --pkg-manager"                  fw boot --pkg-manager irisin
expect_contains "fw boot --pkg-manager fails at parse time" "Unknown option '--pkg-manager'" fw boot --pkg-manager irisin
expect_fail "fw make-cfw rejects --pkg-manager"              fw make-cfw --pkg-manager irisin
expect_contains "fw make-cfw --pkg-manager fails at parse time" "Unknown option '--pkg-manager'" fw make-cfw --pkg-manager irisin
expect_fail "fw setup-shell rejects --pkg-manager"           fw setup-shell --pkg-manager irisin
expect_contains "fw setup-shell --pkg-manager fails at parse time" "Unknown option '--pkg-manager'" fw setup-shell --pkg-manager irisin
expect_fail "fw setup-debugger rejects --pkg-manager"        fw setup-debugger --pkg-manager irisin
expect_fail "fw userspace-reboot rejects --pkg-manager"      fw userspace-reboot --pkg-manager irisin
expect_contains "fw userspace-reboot --pkg-manager fails at parse time" "Unknown option '--pkg-manager'" fw userspace-reboot --pkg-manager irisin
expect_fail "fw prepare rejects --pkg-manager"               fw prepare --pkg-manager irisin
expect_fail "fw get-rd rejects --pkg-manager"                fw get-rd --pkg-manager irisin
expect_fail "fw boot-rd rejects --pkg-manager"               fw boot-rd --pkg-manager irisin
expect_fail "fw restore-cfw rejects --pkg-manager"           fw restore-cfw --pkg-manager irisin
expect_fail "fw verify-cfw rejects --pkg-manager"            fw verify-cfw --pkg-manager irisin
expect_fail "fw prepare-rootfs rejects --pkg-manager"        fw prepare-rootfs --pkg-manager irisin
expect_fail "fw unmount-rootfs rejects --pkg-manager"        fw unmount-rootfs --pkg-manager irisin
expect_fail "fw capture-ticket rejects --pkg-manager"        fw capture-ticket --pkg-manager irisin
expect_fail "fw roothide status rejects --pkg-manager"       fw roothide status --pkg-manager irisin

print -r -- ""; print -r -- "== read-only commands still work =="
expect_ok "profiles"                      profiles
expect_ok "hybrid-profiles"               hybrid-profiles
expect_contains "hybrid-profiles lists iPhone11,6 hybrid id" "iphone11,6-d331pap-22H390+24B156" hybrid-profiles
expect_contains "hybrid-profiles lists bootProfileID" "bootProfileID: iphone11,6-d331pap-22H390" hybrid-profiles
expect_contains "hybrid-profiles lists userlandProfileID" "userlandProfileID: iphone12,5-d431ap-24B156" hybrid-profiles
expect_contains "hybrid-profiles lists validationState" "validationState: reviewed" hybrid-profiles
expect_contains "hybrid-profiles lists kernelPlanName" "kernelPlanName: boot-hybrid-sep" hybrid-profiles
expect_contains "hybrid-profiles lists unverifiedSubsystems" "unverifiedSubsystems:" hybrid-profiles
expect_ok "fw actions"                    fw actions
expect_contains "fw actions lists userspace-reboot" "userspace-reboot" fw actions
expect_contains "fw actions lists roothide" "roothide" fw actions
expect_help "fw --help lists roothide" "roothide" fw --help
expect_help "fw roothide --help lists subcommands" "rerandomize" fw roothide --help
expect_ok "fw roothide status --help" fw roothide status --help
expect_ok "fw roothide blacklist --help" fw roothide blacklist --help
expect_ok "fw roothide varclean --check --help" fw roothide varclean --check --help
expect_ok "fw roothide rerandomize --check --help" fw roothide rerandomize --check --help
expect_fail "fw roothide rerandomize rejects --check --reboot" fw roothide rerandomize --check --reboot
expect_fail "fw roothide blacklist rejects invalid action" fw roothide blacklist bogus
expect_fail "fw roothide blacklist rejects invalid mode" fw roothide blacklist mode invalid
if have "$KC"; then
expect_ok "inspect segments"              inspect "$KC" segments
expect_ok "inspect strings"               inspect "$KC" strings vm_fault_enter_prepare
expect_ok "inspect func"                  inspect "$KC" func 0x2f3a4
expect_ok "inspect dis"                   inspect "$KC" dis 0x2f408 4
expect_ok "inspect xrefs"                 inspect "$KC" xrefs 0xeba
expect_ok "inspect calls"                 inspect "$KC" calls 0x2f3a4
expect_ok "inspect pattern"               inspect "$KC" pattern 0x370001c8
expect_ok "inspect pattern-at"            inspect "$KC" pattern-at 0x2f408 0x370001c8
expect_ok "inspect page-tail-runs"        inspect "$KC" page-tail-runs 2
have "$KERNEL" && expect_ok "profile (kernelcache)" profile "$KERNEL" || skip "profile"
have "$IM4P" && expect_ok "im4p info (real IM4P)" im4p info "$IM4P" || skip "im4p info"
expect_ok "resolve txm boot"              resolve txm boot "$KC"
expect_ok "resolve txm boot --json"       resolve txm boot "$KC" --json
else
  skip "inspect/resolve/profile/im4p checks"
fi

print -r -- ""; print -r -- "== argument order preserved: binary before mode =="
if have "$KC"; then
    expect_ok   "inspect <bin> segments works"  inspect "$KC" segments
    expect_fail "inspect segments <bin> fails"  inspect segments "$KC"
else
    skip "inspect argument order"
fi

print -r -- ""
print -r -- "== help survives after the inspect mode =="
# .captureForPassthrough swallows built-in flags, so these regress silently:
# before the explicit check, `segments --help` reported "takes no parameters"
# and `dis <off> --help` ignored the flag and disassembled.
# No fixture needed: validate() throws the help request before run() opens the
# path, so these must hold on a bare checkout. Gating them behind a firmware
# binary would skip the exact regression they exist to catch.
expect_help "inspect <bin> --help"                  "MODES:" inspect /dev/null --help
expect_help "inspect <bin> segments --help"         "MODES:" inspect /dev/null segments --help
expect_help "inspect <bin> dis <off> --help"        "MODES:" inspect /dev/null dis 0x2f408 --help
expect_help "inspect <bin> pattern <word> -h"       "MODES:" inspect /dev/null pattern 0x370001c8 -h
expect_help "inspect <bin> objc-methods sel --help" "MODES:" inspect /dev/null objc-methods someSel --help
expect_help "help resolves before the file is read" "MODES:" inspect /nonexistent segments --help

print -r -- ""; print -r -- "== option values that begin with a dash =="
# This device boots `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1 serial=3`,
# so a boot-args literal normally starts with a dash. Without
# `parsing: .unconditional` ArgumentParser reports "Missing value for
# '--boot-args'" and the option is unusable for its main purpose.
expect_no_match "--boot-args accepts a leading dash" "Missing value" \
    resolve iboot ibss-bootargs /dev/null --boot-args "-v debug=0x2014e"
expect_no_match "--boot-args accepts a bare -v" "Missing value" \
    resolve iboot ibss-bootargs /dev/null --boot-args "-v"
expect_no_match "apply --boot-args leading dash" "Missing value" \
    apply iboot ibss-bootargs /dev/null /tmp/liter8-assert-out.bin --boot-args "-v x"

print -r -- ""; print -r -- "== the CommCenter data-activation plan is wired up =="
# The plan has to be listed, or provisioning fails late with "unknown plan"
# after an SSHRD trip has already been spent.
expect_contains "userland lists commcenter" "commcenter" resolve userland nope /dev/null
expect_contains "kernel lists boot-sep" "boot-sep" resolve kernel nope /dev/null
expect_contains "kernel lists boot-tfp0" "boot-tfp0" resolve kernel nope /dev/null
expect_contains "kernel lists boot-sep-tfp0" "boot-sep-tfp0" resolve kernel nope /dev/null
expect_contains "kernel lists hybrid-sandbox" "hybrid-sandbox" resolve kernel nope /dev/null
expect_contains "kernel lists boot-hybrid-sep" "boot-hybrid-sep" resolve kernel nope /dev/null
expect_contains "devicetree lists normal-sep" "normal-sep" resolve devicetree nope /dev/null
expect_contains "apply devicetree lists normal-sep" "normal-sep" apply devicetree nope /dev/null /tmp/liter8-assert-dt.bin
expect_fail "commcenter rejects a non-Mach-O" resolve userland commcenter /etc/hosts

print -r -- ""; print -r -- "== errors name the valid values =="
# Validation happens before any file is read, so a placeholder path is fine here.
expect_contains "unknown plan lists plans"          "Plans:"      resolve txm nope /dev/null
expect_contains "unknown component lists them"      "Components:" resolve nope boot /dev/null
expect_contains "unknown inspect mode lists modes"  "Modes:"      inspect /dev/null nope
expect_contains "unknown plan scoped to resolve"    "liter8 resolve" resolve txm nope /dev/null
expect_contains "unknown mode scoped to inspect"    "liter8 inspect" inspect /dev/null nope

print -r -- ""; print -r -- "== runtime errors still report =="
expect_contains "missing file names it" "nonexistent" im4p info /nonexistent
expect_fail     "missing file exits non-zero"        im4p info /nonexistent

print -r -- ""; print -r -- "$pass passed, $fail failed, $skipped skipped"
(( fail == 0 ))
