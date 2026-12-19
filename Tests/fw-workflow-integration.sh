#!/bin/bash
set -euo pipefail

# A tiny IPSW exercises native Swift extraction and the remaining Python build
# handoff without storing or unpacking real firmware.
PATCHER="${1:-.build/debug/liter8}"
PATCHER="$(cd "$(dirname "$PATCHER")" && pwd)/$(basename "$PATCHER")"
TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEST_ROOT"' EXIT

WORK_DIR="$TEST_ROOT/work"
IPSW_FILE="$TEST_ROOT/renamed.ipsw"
RC_IPSW_FILE="$TEST_ROOT/release-candidate.ipsw"
RC_WORK_DIR="$TEST_ROOT/rc-work"
D431_IPSW_FILE="$TEST_ROOT/d431.ipsw"
D431_WORK_DIR="$TEST_ROOT/d431-work"
D331_DUAL_IPSW_FILE="$TEST_ROOT/d331-22H390.ipsw"
D331_DUAL_WORK_DIR="$TEST_ROOT/d331-22H390-work"
DUAL_IPSW_FILE="$TEST_ROOT/dual-board.ipsw"
DUAL_WORK_DIR="$TEST_ROOT/dual-board-work"
BAD_WORK_DIR="$TEST_ROOT/bad-work"
BAD_IPSW_FILE="$TEST_ROOT/traversal.ipsw"
RESOURCE_DIR="$TEST_ROOT/resources"
RUN_DIR="$TEST_ROOT/unrelated-current-directory"
mkdir -p "$WORK_DIR" "$RC_WORK_DIR" "$D431_WORK_DIR" "$D331_DUAL_WORK_DIR" "$DUAL_WORK_DIR" "$BAD_WORK_DIR" "$RESOURCE_DIR/scripts" "$RUN_DIR"

/usr/bin/python3 - "$IPSW_FILE" "$RC_IPSW_FILE" "$D431_IPSW_FILE" "$D331_DUAL_IPSW_FILE" "$DUAL_IPSW_FILE" "$BAD_IPSW_FILE" "$WORK_DIR" <<'PY'
import copy
import plistlib
import sys
import zipfile
from pathlib import Path

ipsw = Path(sys.argv[1])
rc_ipsw = Path(sys.argv[2])
d431_ipsw = Path(sys.argv[3])
d331_dual_ipsw = Path(sys.argv[4])
dual_ipsw = Path(sys.argv[5])
bad_ipsw = Path(sys.argv[6])
work = Path(sys.argv[7])
manifest = {
    "ProductVersion": "27.0",
    "ProductBuildVersion": "24A5390f",
    "SupportedProductTypes": ["iPhone12,1"],
    "BuildIdentities": [{
        "ApBoardID": "0x04",
        "ApChipID": "0x8030",
        "Info": {
            "DeviceClass": "n104ap",
            "Variant": "Developer Erase Install (IPSW)",
        },
        "Manifest": {
            "iBSS": {"Info": {"Path": "Firmware/dfu/iBSS.test.im4p"}},
            "iBEC": {"Info": {"Path": "Firmware/dfu/iBEC.test.im4p"}},
            "RestoreDeviceTree": {"Info": {"Path": "Firmware/all_flash/DeviceTree.test.im4p"}},
            "RestoreKernelCache": {"Info": {"Path": "kernelcache.test"}},
            "RestoreRamDisk": {"Info": {"Path": "restore.dmg"}},
        },
    }],
}
with zipfile.ZipFile(ipsw, "w") as archive:
    archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))

# The same tiny archive with the RC build ID proves the reviewed profile is
# selected from plist identity without relying on the IPSW filename.
rc_manifest = dict(manifest)
rc_manifest["ProductBuildVersion"] = "24A435"
with zipfile.ZipFile(rc_ipsw, "w") as archive:
    archive.writestr("BuildManifest.plist", plistlib.dumps(rc_manifest))

d431_manifest = copy.deepcopy(manifest)
d431_manifest["ProductVersion"] = "27.0.1"
d431_manifest["ProductBuildVersion"] = "24A446"
d431_manifest["SupportedProductTypes"] = ["iPhone12,3", "iPhone12,5"]
d431_manifest["BuildIdentities"][0]["ApBoardID"] = "0x02"
d431_manifest["BuildIdentities"][0]["Info"]["DeviceClass"] = "d431ap"
with zipfile.ZipFile(d431_ipsw, "w") as archive:
    archive.writestr("BuildManifest.plist", plistlib.dumps(d431_manifest))

# 24A437 ships one IPSW for both Pro boards, so its manifest carries two build
# identities and two profiles match it. Liter8 cannot tell which phone is
# attached from the archive, so it has to ask rather than pick.
dual_manifest = copy.deepcopy(manifest)
dual_manifest["ProductVersion"] = "27.0"
dual_manifest["ProductBuildVersion"] = "24A437"
dual_manifest["SupportedProductTypes"] = ["iPhone12,3", "iPhone12,5"]
d421_identity = copy.deepcopy(dual_manifest["BuildIdentities"][0])
d421_identity["ApBoardID"] = "0x06"
d421_identity["Info"]["DeviceClass"] = "d421ap"
d431_identity = copy.deepcopy(dual_manifest["BuildIdentities"][0])
d431_identity["ApBoardID"] = "0x02"
d431_identity["Info"]["DeviceClass"] = "d431ap"
dual_manifest["BuildIdentities"] = [d421_identity, d431_identity]
with zipfile.ZipFile(dual_ipsw, "w") as archive:
    archive.writestr("BuildManifest.plist", plistlib.dumps(dual_manifest))

# 22H390 ships one IPSW for both d331 boards (d331ap and d331pap), both
# profiled as .experimental, so a prepared tree matches two profiles until
# --board selects one and --experimental opts in.
d331_dual_manifest = copy.deepcopy(manifest)
d331_dual_manifest["ProductVersion"] = "18.7.12"
d331_dual_manifest["ProductBuildVersion"] = "22H390"
d331_dual_manifest["SupportedProductTypes"] = ["iPhone11,2", "iPhone11,4", "iPhone11,6"]
d331ap_identity = copy.deepcopy(d331_dual_manifest["BuildIdentities"][0])
d331ap_identity["ApChipID"] = "0x8020"
d331ap_identity["ApBoardID"] = "0x0A"
d331ap_identity["Info"]["DeviceClass"] = "d331ap"
d331ap_identity["Manifest"]["iBSS"]["Info"]["Path"] = "Firmware/dfu/iBSS.d331.RELEASE.im4p"
d331ap_identity["Manifest"]["iBEC"]["Info"]["Path"] = "Firmware/dfu/iBEC.d331.RELEASE.im4p"
d331ap_identity["Manifest"]["RestoreDeviceTree"]["Info"]["Path"] = "Firmware/all_flash/DeviceTree.d331ap.im4p"
d331pap_identity = copy.deepcopy(d331_dual_manifest["BuildIdentities"][0])
d331pap_identity["ApChipID"] = "0x8020"
d331pap_identity["ApBoardID"] = "0x1A"
d331pap_identity["Info"]["DeviceClass"] = "d331pap"
d331pap_identity["Manifest"]["iBSS"]["Info"]["Path"] = "Firmware/dfu/iBSS.d331p.RELEASE.im4p"
d331pap_identity["Manifest"]["iBEC"]["Info"]["Path"] = "Firmware/dfu/iBEC.d331p.RELEASE.im4p"
d331pap_identity["Manifest"]["RestoreDeviceTree"]["Info"]["Path"] = "Firmware/all_flash/DeviceTree.d331pap.im4p"
d331_dual_manifest["BuildIdentities"] = [d331ap_identity, d331pap_identity]
with zipfile.ZipFile(d331_dual_ipsw, "w") as archive:
    archive.writestr("BuildManifest.plist", plistlib.dumps(d331_dual_manifest))

# The manifest is valid, but extraction must reject the parent traversal before
# it can write outside Liter8's staging directory.
with zipfile.ZipFile(bad_ipsw, "w") as archive:
    archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
    archive.writestr("../escaped", b"must not be written")

(work.parent / "resources" / "requirements.txt").write_text("# explicit test Python needs no packages\n")
(work.parent / "resources" / "scripts" / "verify_cfw.py").write_text('''
import os
from pathlib import Path
expected = Path.cwd() / "iPhone12,1_27.0_24A5390f_Restore"
assert Path(os.environ["IPSW_SRC"]).resolve() == expected.resolve()
assert Path(os.environ["LITER8_RESOURCE_DIR"]).resolve() == Path(__file__).resolve().parent.parent
assert os.environ.get("LITER8_FRESH_TICKET") == "0"
assert os.environ.get("LITER8_WITH_SEP") == "0"
assert "LITER8_AP_TICKET" not in os.environ
assert "LITER8_JB_MODE" not in os.environ
assert "LITER8_PKG_MANAGER" not in os.environ
context = Path(os.environ["LITER8_CONTEXT"])
assert context.resolve() == (Path.cwd() / "context.json").resolve()
document = __import__("json").loads(context.read_text())
assert document["schema"] == 3
assert document["components"]["iBSS"] == "Firmware/dfu/iBSS.test.im4p"
assert document["bootPlan"] == {
    "normalIBSSAdditionalPlans": ["ibss-skip-display-init"],
    "restoreIBSSAdditionalPlans": ["ibss-skip-display-init"],
    "preservesIM4PCompression": False,
    "patchesRestoreIBEC": True,
    "normalBootUsesStaticTrustCache": False,
    "optionalPassthroughFirmware": [],
    "supportsTFP0KernelTaskPort": False,
}
# A boot-time ticket needs the literal and the identity, never a Python copy.
assert "rd=md0" in document["bootArguments"]["restore"]
assert document["tss"]["deviceClass"] == "n104ap"
assert isinstance(document["tss"]["boardID"], int)
''')

boot_stub = '''
import json
import os
from pathlib import Path

expected = Path(os.environ["IPSW_SRC"]).resolve()
assert expected.parent == Path.cwd().resolve()
assert expected.name in {
    "iPhone12,1_27.0_24A5390f_Restore",
    "iPhone12,1_27.0_24A435_Restore",
    "iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore",
}
assert Path(os.environ["LITER8_RESOURCE_DIR"]).resolve() == Path(__file__).resolve().parent.parent
context = Path(os.environ["LITER8_CONTEXT"])
assert context.resolve() == (Path.cwd() / "context.json").resolve()
document = json.loads(context.read_text())
assert document["schema"] == 3
assert isinstance(document["bootArguments"]["normal"], str) and document["bootArguments"]["normal"]
handoff = {
    "action": os.environ.get("LITER8_FW_ACTION"),
    "has_ap_ticket": "LITER8_AP_TICKET" in os.environ,
    "ap_ticket": os.environ.get("LITER8_AP_TICKET"),
    "fresh_ticket": os.environ.get("LITER8_FRESH_TICKET"),
    "serial": os.environ.get("LITER8_SERIAL"),
    "with_sep": os.environ.get("LITER8_WITH_SEP"),
    "tfp0": os.environ.get("LITER8_TFP0"),
    "hybrid_ios27": os.environ.get("LITER8_HYBRID_IOS27"),
    "hybrid_bundle": os.environ.get("LITER8_HYBRID_BUNDLE"),
    "hybrid_rollback": os.environ.get("LITER8_HYBRID_ROLLBACK"),
    "check_only": os.environ.get("LITER8_CHECK_ONLY"),
    "has_jb_mode": "LITER8_JB_MODE" in os.environ,
    "jb_mode": os.environ.get("LITER8_JB_MODE"),
    "has_pkg_manager": "LITER8_PKG_MANAGER" in os.environ,
    "pkg_manager": os.environ.get("LITER8_PKG_MANAGER"),
    "boot_arguments_normal": document["bootArguments"]["normal"],
}
(Path.cwd() / "stub-handoff.json").write_text(json.dumps(handoff))
'''
(work.parent / "resources" / "scripts" / "get_boot.py").write_text(boot_stub)
(work.parent / "resources" / "scripts" / "device_boot.py").write_text(boot_stub)
(work.parent / "resources" / "scripts" / "device_provision.py").write_text(boot_stub)
(work.parent / "resources" / "scripts" / "device_hybrid_provision.py").write_text(boot_stub)

userspace_reboot_stub = '''
import json
import os
from pathlib import Path

assert Path(os.environ["LITER8_RESOURCE_DIR"]).resolve() == Path(__file__).resolve().parent.parent
context = Path(os.environ["LITER8_CONTEXT"])
assert context.resolve() == (Path.cwd() / "context.json").resolve()
document = json.loads(context.read_text())
assert document["schema"] == 3
assert Path(os.environ["IPSW_SRC"]).resolve() == Path(document["sourceRoot"]).resolve()
assert Path(os.environ["IPSW_SRC"]).resolve().parent == Path.cwd().resolve()
handoff = {
    "action": os.environ.get("LITER8_FW_ACTION"),
    "check_only": os.environ.get("LITER8_CHECK_ONLY"),
    "experimental_workflow": os.environ.get("LITER8_EXPERIMENTAL_WORKFLOW"),
    "ipsw_src": os.environ.get("IPSW_SRC"),
    "has_ap_ticket": "LITER8_AP_TICKET" in os.environ,
    "fresh_ticket": os.environ.get("LITER8_FRESH_TICKET"),
    "has_launchd_sha": "LITER8_LAUNCHD_SHA" in os.environ,
    "has_launchd_cache_sha": "LITER8_LAUNCHD_CACHE_SHA" in os.environ,
    "has_launchd_cache_daemons": "LITER8_LAUNCHD_CACHE_DAEMONS" in os.environ,
    "has_setup_methods": "LITER8_SETUP_METHODS" in os.environ,
    "has_jb_mode": "LITER8_JB_MODE" in os.environ,
    "jb_mode": os.environ.get("LITER8_JB_MODE"),
    "has_pkg_manager": "LITER8_PKG_MANAGER" in os.environ,
    "pkg_manager": os.environ.get("LITER8_PKG_MANAGER"),
}
(Path.cwd() / "stub-handoff.json").write_text(json.dumps(handoff))
'''
(work.parent / "resources" / "scripts" / "device_userspace_reboot.py").write_text(userspace_reboot_stub)
PY

# Resource discovery and firmware outputs must not depend on the directory from
# which the operator happened to launch Liter8.
cd "$RUN_DIR"

# --file must beat the deliberately wrong IPSW_FILE inherited by the CLI.
IPSW_FILE=/deliberately/wrong.ipsw WORK_DIR="$WORK_DIR" \
    "$PATCHER" fw prepare --file "$IPSW_FILE"

test -f "$WORK_DIR/iPhone12,1_27.0_24A5390f_Restore/.extract-complete"

WORK_DIR="$RC_WORK_DIR" "$PATCHER" fw prepare --file "$RC_IPSW_FILE"
test -f "$RC_WORK_DIR/iPhone12,1_27.0_24A435_Restore/.extract-complete"

if "$PATCHER" fw prepare --file "$D431_IPSW_FILE" --work-dir "$D431_WORK_DIR" > "$TEST_ROOT/d431-refusal.log" 2>&1; then
    echo "D431 unexpectedly accepted without --experimental" >&2
    exit 1
fi
grep -q 'is experimental; rerun with --experimental' "$TEST_ROOT/d431-refusal.log"
"$PATCHER" fw prepare --file "$D431_IPSW_FILE" --work-dir "$D431_WORK_DIR" --experimental > "$TEST_ROOT/d431-opt-in.log"
grep -q 'firmware profile: iphone12,5-d431ap-24A446' "$TEST_ROOT/d431-opt-in.log"

# A dual-board IPSW matches two profiles. Picking one silently would hand a
# phone the other board's boot plan and iBSS, so this must refuse and say how.
if "$PATCHER" fw prepare --file "$DUAL_IPSW_FILE" --work-dir "$DUAL_WORK_DIR" --experimental \
    > "$TEST_ROOT/dual-refusal.log" 2>&1; then
    echo "dual-board IPSW unexpectedly accepted without --board" >&2
    exit 1
fi
grep -q 'several boards' "$TEST_ROOT/dual-refusal.log"
grep -q 'd421ap, d431ap' "$TEST_ROOT/dual-refusal.log"
grep -q -- '--board' "$TEST_ROOT/dual-refusal.log"

# Each board selects its own profile, never the other's.
for board_case in "d421ap:iphone12,3-d421ap-24A437" "d431ap:iphone12,5-d431ap-24A437"; do
    board="${board_case%%:*}"
    expected="${board_case##*:}"
    rm -rf "$DUAL_WORK_DIR" && mkdir -p "$DUAL_WORK_DIR"
    "$PATCHER" fw prepare --file "$DUAL_IPSW_FILE" --work-dir "$DUAL_WORK_DIR" \
        --experimental --board "$board" > "$TEST_ROOT/dual-$board.log"
    grep -q "firmware profile: $expected" "$TEST_ROOT/dual-$board.log"
done

# A board this IPSW does not carry is a typo, so name the ones it does.
if "$PATCHER" fw prepare --file "$DUAL_IPSW_FILE" --work-dir "$DUAL_WORK_DIR" \
    --experimental --board n104ap > "$TEST_ROOT/dual-wrong-board.log" 2>&1; then
    echo "unknown --board unexpectedly accepted" >&2
    exit 1
fi

# A single-board IPSW must still work with no --board at all.
grep -q 'firmware profile: iphone12,5-d431ap-24A446' "$TEST_ROOT/d431-opt-in.log"

if WORK_DIR="$BAD_WORK_DIR" "$PATCHER" fw prepare --file "$BAD_IPSW_FILE"; then
    echo "unsafe IPSW member unexpectedly extracted" >&2
    exit 1
fi
test ! -e "$BAD_WORK_DIR/escaped"

# The validated work tree must beat a stale legacy IPSW_SRC value, and
# unrelated actions scrub inherited LITER8_FRESH_TICKET / LITER8_AP_TICKET / LITER8_WITH_SEP / LITER8_JB_MODE / LITER8_PKG_MANAGER.
IPSW_SRC=/deliberately/wrong-tree LITER8_FRESH_TICKET=1 LITER8_WITH_SEP=1 LITER8_AP_TICKET=/deliberately/stale.im4m LITER8_JB_MODE=roothide LITER8_PKG_MANAGER=both \
    WORK_DIR="$WORK_DIR" \
    "$PATCHER" fw verify-cfw --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"

# Exercise the Swift -> Python handoff for default saved-ticket vs --fresh-ticket
# normal boot, ensuring inherited environment variables never leak across modes.
REAL_TICKET="$TEST_ROOT/real-ticket.im4m"
printf 'IM4M-stub' > "$REAL_TICKET"

assert_handoff_in() {
    local target_work_dir="$1"
    shift
    /usr/bin/python3 - "$target_work_dir" "$target_work_dir/stub-handoff.json" "$target_work_dir/context.json" "$@" <<'PY'
import json
import sys
from pathlib import Path

work_dir = Path(sys.argv[1]).resolve()
handoff = json.loads(Path(sys.argv[2]).read_text())
context = json.loads(Path(sys.argv[3]).read_text())
mode = sys.argv[4]

if mode == "get-boot-default":
    expected_ticket = Path(sys.argv[5]).resolve()
    assert handoff["action"] == "get-boot"
    assert handoff["fresh_ticket"] == "0"
    assert handoff["with_sep"] == "0"
    assert handoff["tfp0"] == "0"
    assert handoff["hybrid_ios27"] == "0"
    assert handoff["has_jb_mode"] is False
    assert handoff["has_pkg_manager"] is False
    assert handoff["has_ap_ticket"] is True
    assert Path(handoff["ap_ticket"]).resolve() == expected_ticket
    assert handoff["serial"] == "0"
elif mode == "get-boot-with-sep-tfp0":
    assert handoff["action"] == "get-boot"
    assert handoff["fresh_ticket"] == "1"
    assert handoff["with_sep"] == "1"
    assert handoff["tfp0"] == "1"
    assert handoff["hybrid_ios27"] == "0"
    assert handoff["has_jb_mode"] is False
    assert handoff["has_pkg_manager"] is False
    assert handoff["has_ap_ticket"] is False
elif mode == "get-boot-with-sep":
    expected_ticket = Path(sys.argv[5]).resolve()
    assert handoff["action"] == "get-boot"
    assert handoff["fresh_ticket"] == "0"
    assert handoff["with_sep"] == "1"
    assert handoff["tfp0"] == "0"
    assert handoff["hybrid_ios27"] == "0"
    assert handoff["has_jb_mode"] is False
    assert handoff["has_pkg_manager"] is False
    assert handoff["has_ap_ticket"] is True
    assert Path(handoff["ap_ticket"]).resolve() == expected_ticket
    assert handoff["serial"] == "0"
elif mode == "get-boot-hybrid-ios27":
    assert handoff["action"] == "get-boot"
    assert handoff["fresh_ticket"] == "1"
    assert handoff["with_sep"] == "1"
    assert handoff["tfp0"] == "0"
    assert handoff["hybrid_ios27"] == "1"
    assert handoff["has_jb_mode"] is False
    assert handoff["has_pkg_manager"] is False
    assert handoff["has_ap_ticket"] is False
    assert context["profileID"] == "iphone11,6-d331pap-22H390"
elif mode in ("provision-default", "provision-with-sep", "finalize-default", "finalize-with-sep"):
    want_action = "provision" if mode.startswith("provision-") else "finalize"
    want_sep = "1" if mode.endswith("-with-sep") else "0"
    assert handoff["action"] == want_action
    assert handoff["with_sep"] == want_sep
    assert handoff["tfp0"] == "0"
    assert handoff["has_jb_mode"] is True
    assert handoff["jb_mode"] == "rootless"
    assert handoff["has_pkg_manager"] is True
    assert handoff["pkg_manager"] == "irisin"
elif mode == "jb-mode":
    want_action = sys.argv[5]
    want_mode = sys.argv[6]
    assert handoff["action"] == want_action
    assert handoff["has_jb_mode"] is True
    assert handoff["jb_mode"] == want_mode
    if want_action in ("bootstrap", "provision", "finalize", "hybrid-provision"):
        assert handoff["has_pkg_manager"] is True
        assert handoff["pkg_manager"] == "irisin"
    else:
        assert handoff["has_pkg_manager"] is False
elif mode == "pkg-manager":
    want_action = sys.argv[5]
    want_pkg = sys.argv[6]
    assert handoff["action"] == want_action
    assert handoff["has_pkg_manager"] is True
    assert handoff["pkg_manager"] == want_pkg
elif mode == "pkg-manager-scrubbed":
    want_action = sys.argv[5]
    assert handoff["action"] == want_action
    assert handoff["has_pkg_manager"] is False
elif mode == "hybrid-provision":
    want_jb = sys.argv[5]
    want_pkg = sys.argv[6]
    assert handoff["action"] == "hybrid-provision"
    assert handoff["hybrid_ios27"] == "1"
    assert handoff["has_jb_mode"] is True
    assert handoff["jb_mode"] == want_jb
    assert handoff["has_pkg_manager"] is True
    assert handoff["pkg_manager"] == want_pkg
    assert context["profileID"] == "iphone11,6-d331pap-22H390"
elif mode == "get-boot-fresh":
    assert handoff["action"] == "get-boot"
    assert handoff["fresh_ticket"] == "1"
    assert handoff["with_sep"] == "0"
    assert handoff["tfp0"] == "0"
    assert handoff["has_pkg_manager"] is False
    assert handoff["has_ap_ticket"] is False
    assert isinstance(context["bootArguments"]["normal"], str)
    assert context["bootArguments"]["normal"]
    assert "serial=3" not in context["bootArguments"]["normal"]
elif mode == "boot-default":
    assert handoff["action"] == "boot"
    assert handoff["fresh_ticket"] == "0"
    assert handoff["with_sep"] == "0"
    assert handoff["tfp0"] == "0"
    assert handoff["has_jb_mode"] is False
    assert handoff["has_pkg_manager"] is False
    assert handoff["has_ap_ticket"] is False
    assert handoff["serial"] == "0"
elif mode == "boot-fresh-serial":
    assert handoff["action"] == "boot"
    assert handoff["fresh_ticket"] == "1"
    assert handoff["with_sep"] == "0"
    assert handoff["serial"] == "1"
    assert handoff["has_ap_ticket"] is False
    assert "serial=3" in context["bootArguments"]["normal"]
    assert handoff["boot_arguments_normal"] == context["bootArguments"]["normal"]
elif mode == "boot-fresh-no-serial":
    assert handoff["action"] == "boot"
    assert handoff["fresh_ticket"] == "1"
    assert handoff["with_sep"] == "0"
    assert handoff["serial"] == "0"
    assert handoff["has_ap_ticket"] is False
    assert "serial=3" not in context["bootArguments"]["normal"]
    assert handoff["boot_arguments_normal"] == context["bootArguments"]["normal"]
elif mode == "userspace-reboot-default":
    expected_src = (work_dir / "iPhone12,1_27.0_24A5390f_Restore").resolve()
    assert handoff["action"] == "userspace-reboot"
    assert handoff["check_only"] is None
    assert Path(handoff["ipsw_src"]).resolve() == expected_src
    assert Path(context["sourceRoot"]).resolve() == expected_src
    assert context["profileID"] == "iphone12,1-n104ap-24A5390f"
    assert handoff["has_ap_ticket"] is False
    assert handoff["fresh_ticket"] == "0"
    assert handoff["has_launchd_sha"] is False
    assert handoff["has_launchd_cache_sha"] is False
    assert handoff["has_launchd_cache_daemons"] is False
    assert handoff["has_setup_methods"] is False
    assert handoff["has_pkg_manager"] is False
elif mode == "userspace-reboot-check":
    expected_src = (work_dir / "iPhone12,1_27.0_24A5390f_Restore").resolve()
    assert handoff["action"] == "userspace-reboot"
    assert handoff["check_only"] == "1"
    assert Path(handoff["ipsw_src"]).resolve() == expected_src
    assert Path(context["sourceRoot"]).resolve() == expected_src
    assert context["profileID"] == "iphone12,1-n104ap-24A5390f"
    assert handoff["has_ap_ticket"] is False
    assert handoff["fresh_ticket"] == "0"
    assert handoff["has_launchd_sha"] is False
    assert handoff["has_launchd_cache_sha"] is False
    assert handoff["has_launchd_cache_daemons"] is False
    assert handoff["has_setup_methods"] is False
    assert handoff["has_pkg_manager"] is False
elif mode in ("userspace-reboot-d331pap-default", "userspace-reboot-d331pap-check"):
    expected_src = (work_dir / "iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore").resolve()
    assert handoff["action"] == "userspace-reboot"
    if mode == "userspace-reboot-d331pap-default":
        assert handoff["check_only"] is None
    else:
        assert handoff["check_only"] == "1"
    assert handoff["experimental_workflow"] is None
    assert Path(handoff["ipsw_src"]).resolve() == expected_src
    assert Path(context["sourceRoot"]).resolve() == expected_src
    assert context["profileID"] == "iphone11,6-d331pap-22H390"
    assert context["productVersion"] == "18.7.12"
    assert context["build"] == "22H390"
    assert context["productType"] == "iPhone11,6"
    assert context["deviceClass"] == "d331pap"
    assert context["components"]["iBSS"] == "Firmware/dfu/iBSS.d331p.RELEASE.im4p"
    assert context["tss"]["deviceClass"] == "d331pap"
    assert context["tss"]["boardID"] == 0x1A
    assert context["tss"]["chipID"] == 0x8020
    assert context["bootPlan"]["preservesIM4PCompression"] is True
    assert context["bootPlan"]["normalBootUsesStaticTrustCache"] is True
    assert context["bootPlan"]["optionalPassthroughFirmware"] == [
        "Ap,SecurePageTableMonitor",
        "PMP",
    ]
    assert handoff["has_ap_ticket"] is False
    assert handoff["fresh_ticket"] == "0"
    assert handoff["has_launchd_sha"] is False
    assert handoff["has_launchd_cache_sha"] is False
    assert handoff["has_launchd_cache_daemons"] is False
    assert handoff["has_setup_methods"] is False
    assert handoff["has_pkg_manager"] is False
else:
    raise AssertionError(f"unknown mode: {mode}")
PY
}

assert_handoff() {
    assert_handoff_in "$WORK_DIR" "$@"
}

# 1. Default fw get-boot scrubs inherited LITER8_FRESH_TICKET=1, LITER8_WITH_SEP=1,
#    LITER8_TFP0=1, LITER8_JB_MODE=roothide, and LITER8_PKG_MANAGER=both, and passes --ticket.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_AP_TICKET=/deliberately/stale.im4m LITER8_FRESH_TICKET=1 LITER8_WITH_SEP=1 LITER8_TFP0=1 LITER8_JB_MODE=roothide LITER8_PKG_MANAGER=both \
    "$PATCHER" fw get-boot --work-dir "$WORK_DIR" --ticket "$REAL_TICKET" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff get-boot-default "$REAL_TICKET"

# 2. fw get-boot --fresh-ticket succeeds with no apticket.im4m, scrubs stale
#    LITER8_AP_TICKET, sets LITER8_FRESH_TICKET=1, and writes bootArguments.normal.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_AP_TICKET=/deliberately/stale.im4m \
    "$PATCHER" fw get-boot --fresh-ticket --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff get-boot-fresh

# 3. Default fw boot scrubs inherited LITER8_FRESH_TICKET=1, LITER8_AP_TICKET, LITER8_JB_MODE, and LITER8_PKG_MANAGER.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_FRESH_TICKET=1 LITER8_AP_TICKET=/deliberately/stale.im4m LITER8_TFP0=1 LITER8_JB_MODE=roothide LITER8_PKG_MANAGER=both \
    "$PATCHER" fw boot --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff boot-default

# 4. fw boot --fresh-ticket --serial passes LITER8_FRESH_TICKET=1, LITER8_SERIAL=1,
#    scrubs LITER8_AP_TICKET, and exports serial=3 in context.json bootArguments.normal.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_AP_TICKET=/deliberately/stale.im4m \
    "$PATCHER" fw boot --fresh-ticket --serial --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff boot-fresh-serial

# 5. fw boot --fresh-ticket without --serial overrides inherited LITER8_SERIAL=1
#    and omits serial=3 from context.json bootArguments.normal.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_SERIAL=1 LITER8_AP_TICKET=/deliberately/stale.im4m \
    "$PATCHER" fw boot --fresh-ticket --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff boot-fresh-no-serial

# 6. fw get-boot --fresh-ticket --ticket fails closed before launching Python.
rm -f "$WORK_DIR/stub-handoff.json"
if "$PATCHER" fw get-boot --fresh-ticket --ticket "$REAL_TICKET" \
    --work-dir "$WORK_DIR" --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-mutex.log" 2>&1; then
    echo "fw get-boot --fresh-ticket --ticket unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'cannot be combined with --ticket' "$TEST_ROOT/get-boot-mutex.log"
test ! -e "$WORK_DIR/stub-handoff.json"

# 7. fw boot --serial without --fresh-ticket fails closed before launching Python.
rm -f "$WORK_DIR/stub-handoff.json"
if "$PATCHER" fw boot --serial --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/boot-serial-mutex.log" 2>&1; then
    echo "fw boot --serial without --fresh-ticket unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'only valid with --fresh-ticket' "$TEST_ROOT/boot-serial-mutex.log"
test ! -e "$WORK_DIR/stub-handoff.json"

# 8. Default fw get-boot without any ticket file fails closed even when
#    LITER8_AP_TICKET is set in the caller's environment.
rm -f "$WORK_DIR/stub-handoff.json"
if LITER8_AP_TICKET=/tmp/foo \
    "$PATCHER" fw get-boot --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-missing-ticket.log" 2>&1; then
    echo "fw get-boot without a ticket file unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'needs an APTicket' "$TEST_ROOT/get-boot-missing-ticket.log"
test ! -e "$WORK_DIR/stub-handoff.json"

# 9. fw get-boot --with-sep passes LITER8_WITH_SEP=1.
rm -f "$WORK_DIR/stub-handoff.json"
"$PATCHER" fw get-boot --with-sep --work-dir "$WORK_DIR" --ticket "$REAL_TICKET" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff get-boot-with-sep "$REAL_TICKET"

# 9a. fw get-boot --with-sep --tfp0 passes both flags on a tfp0-supporting
#     profile (24A435) and selects the combined plan through the handoff.
rm -f "$RC_WORK_DIR/stub-handoff.json"
"$PATCHER" fw get-boot --fresh-ticket --with-sep --tfp0 --work-dir "$RC_WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$RC_WORK_DIR" get-boot-with-sep-tfp0

# 9b. fw provision and fw finalize propagate --with-sep explicitly and scrub
#     any inherited LITER8_WITH_SEP=1 when the flag is omitted.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_WITH_SEP=1 "$PATCHER" fw provision --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff provision-default

rm -f "$WORK_DIR/stub-handoff.json"
"$PATCHER" fw provision --with-sep --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff provision-with-sep

rm -f "$WORK_DIR/stub-handoff.json"
LITER8_WITH_SEP=1 "$PATCHER" fw finalize --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff finalize-default

rm -f "$WORK_DIR/stub-handoff.json"
"$PATCHER" fw finalize --with-sep --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff finalize-with-sep

# 10. fw get-boot --with-sep --tfp0 still fails closed before launching Python
#     on a profile whose bootPlan has supportsTFP0KernelTaskPort == false (24A5390f).
rm -f "$WORK_DIR/stub-handoff.json"
if "$PATCHER" fw get-boot --with-sep --tfp0 --work-dir "$WORK_DIR" --ticket "$REAL_TICKET" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-sep-tfp0-unsupported.log" 2>&1; then
    echo "fw get-boot --with-sep --tfp0 unexpectedly succeeded on non-tfp0 profile" >&2
    exit 1
fi
grep -q 'tfp0 is not supported for firmware profile' "$TEST_ROOT/get-boot-sep-tfp0-unsupported.log"
test ! -e "$WORK_DIR/stub-handoff.json"

# 11. CLI `resolve`/`apply` wiring for `devicetree normal-sep` and `kernel boot-sep`.
/usr/bin/python3 - "$TEST_ROOT/dt.im4p" <<'PY'
import struct
import sys
from pathlib import Path

def tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 128:
        hdr = bytes([tag, n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        hdr = bytes([tag, 0x80 | len(raw)]) + raw
    return hdr + value

def prop(name: str, val: bytes) -> bytes:
    nb = name.encode("utf-8").ljust(32, b"\x00")
    pad = b"\x00" * (((len(val) + 3) & ~3) - len(val))
    return nb + struct.pack("<I", len(val)) + val + pad

def node(name: str, props: list[tuple[str, bytes]], children: list[bytes]) -> bytes:
    all_props = [("name", name.encode("utf-8") + b"\x00")] + props
    return (
        struct.pack("<II", len(all_props), len(children))
        + b"".join(prop(k, v) for k, v in all_props)
        + b"".join(children)
    )

dt = node("device-tree", [], [
    node("defaults", [("content-protect", struct.pack("<I", 1))], []),
    node("product", [], []),
    node("chosen", [], []),
])
im4p = tlv(0x30, b"".join([tlv(0x16, b"IM4P"), tlv(0x16, b"dtre"), tlv(0x16, b"test"), tlv(0x04, dt)]))
Path(sys.argv[1]).write_bytes(im4p)
PY

"$PATCHER" resolve devicetree normal-sep "$TEST_ROOT/dt.im4p" > "$TEST_ROOT/dt-resolve.log"
grep -qF 'devicetree del-prop: /defaults/content-protect [removed]' "$TEST_ROOT/dt-resolve.log"
grep -qF 'devicetree set-prop: /defaults/no-effaceable-storage [added]' "$TEST_ROOT/dt-resolve.log"
grep -qF 'devicetree set-prop: /chosen/ephemeral-storage [added]' "$TEST_ROOT/dt-resolve.log"
if grep -qF 'boot-ios-diagnostics' "$TEST_ROOT/dt-resolve.log"; then
    echo "normal-sep unexpectedly included boot-ios-diagnostics" >&2
    exit 1
fi
"$PATCHER" apply devicetree normal-sep "$TEST_ROOT/dt.im4p" "$TEST_ROOT/dt-patched.im4p" > "$TEST_ROOT/dt-apply.log"
test -f "$TEST_ROOT/dt-patched.im4p"
"$PATCHER" resolve devicetree normal-sep "$TEST_ROOT/dt-patched.im4p" > "$TEST_ROOT/dt-reapply.log"
grep -qF 'devicetree del-prop: /defaults/content-protect [already-applied]' "$TEST_ROOT/dt-reapply.log"
grep -qF 'devicetree set-prop: /defaults/no-effaceable-storage [already-applied]' "$TEST_ROOT/dt-reapply.log"
grep -qF 'devicetree set-prop: /chosen/ephemeral-storage [already-applied]' "$TEST_ROOT/dt-reapply.log"

if "$PATCHER" resolve kernel boot-sep /dev/null > "$TEST_ROOT/kernel-boot-sep.log" 2>&1; then
    echo "resolve kernel boot-sep /dev/null unexpectedly succeeded" >&2
    exit 1
fi
if grep -qE 'unknown plan|unknown resolver' "$TEST_ROOT/kernel-boot-sep.log"; then
    echo "kernel boot-sep was not dispatched to KernelBootWithSEPResolver" >&2
    exit 1
fi

if "$PATCHER" resolve kernel boot-sep-tfp0 /dev/null > "$TEST_ROOT/kernel-boot-sep-tfp0.log" 2>&1; then
    echo "resolve kernel boot-sep-tfp0 /dev/null unexpectedly succeeded" >&2
    exit 1
fi
if grep -qE 'unknown plan|unknown resolver' "$TEST_ROOT/kernel-boot-sep-tfp0.log"; then
    echo "kernel boot-sep-tfp0 was not dispatched to KernelBootWithSEPTFP0Resolver" >&2
    exit 1
fi

if "$PATCHER" resolve kernel hybrid-sandbox /dev/null > "$TEST_ROOT/kernel-hybrid-sandbox.log" 2>&1; then
    echo "resolve kernel hybrid-sandbox /dev/null unexpectedly succeeded" >&2
    exit 1
fi
if grep -qE 'unknown plan|unknown resolver' "$TEST_ROOT/kernel-hybrid-sandbox.log"; then
    echo "kernel hybrid-sandbox was not dispatched to KernelHybridSandboxResolver" >&2
    exit 1
fi

if "$PATCHER" resolve kernel boot-hybrid-sep /dev/null > "$TEST_ROOT/kernel-boot-hybrid-sep.log" 2>&1; then
    echo "resolve kernel boot-hybrid-sep /dev/null unexpectedly succeeded" >&2
    exit 1
fi
if grep -qE 'unknown plan|unknown resolver' "$TEST_ROOT/kernel-boot-hybrid-sep.log"; then
    echo "kernel boot-hybrid-sep was not dispatched to KernelBootHybridSEPResolver" >&2
    exit 1
fi

# 12. fw userspace-reboot dispatches to device_userspace_reboot.py without
#     LITER8_CHECK_ONLY, LITER8_PKG_MANAGER, or rootfs-only LITER8_LAUNCHD_* variables.
rm -f "$WORK_DIR/stub-handoff.json"
LITER8_FRESH_TICKET=1 LITER8_AP_TICKET=/deliberately/stale.im4m LITER8_PKG_MANAGER=both \
    "$PATCHER" fw userspace-reboot --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff userspace-reboot-default

# 13. fw userspace-reboot --check passes LITER8_CHECK_ONLY=1 without rootfs-only env vars.
rm -f "$WORK_DIR/stub-handoff.json"
"$PATCHER" fw userspace-reboot --check --work-dir "$WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff userspace-reboot-check

# 14. fw userspace-reboot enforces the experimental gate before launching Python.
rm -f "$D431_WORK_DIR/stub-handoff.json"
if "$PATCHER" fw userspace-reboot --work-dir "$D431_WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/userspace-reboot-experimental.log" 2>&1; then
    echo "fw userspace-reboot unexpectedly accepted experimental profile without --experimental" >&2
    exit 1
fi
grep -q 'is experimental; rerun with --experimental' "$TEST_ROOT/userspace-reboot-experimental.log"
test ! -e "$D431_WORK_DIR/stub-handoff.json"

# Prepare a multi-board 22H390 (d331ap + d331pap) synthetic work directory.
# d331pap (iPhone XS Max) is .reviewed, so --board d331pap succeeds WITHOUT --experimental.
"$PATCHER" fw prepare --file "$D331_DUAL_IPSW_FILE" --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap > "$TEST_ROOT/d331-22H390-prepare.log"
grep -q 'firmware profile: iphone11,6-d331pap-22H390' "$TEST_ROOT/d331-22H390-prepare.log"
test -f "$D331_DUAL_WORK_DIR/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore/.extract-complete"

# 15. Multi-board 22H390 (d331ap experimental + d331pap reviewed): fw userspace-reboot
#     without --board fails closed with multi-board ambiguity (with OR without
#     --experimental) rather than silently picking d331pap.
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json" "$D331_DUAL_WORK_DIR/context.json"
if "$PATCHER" fw userspace-reboot --work-dir "$D331_DUAL_WORK_DIR" --experimental \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/userspace-reboot-d331-ambiguous.log" 2>&1; then
    echo "fw userspace-reboot unexpectedly accepted multi-board 22H390 without --board" >&2
    exit 1
fi
grep -q 'several boards' "$TEST_ROOT/userspace-reboot-d331-ambiguous.log"
grep -q 'd331ap, d331pap' "$TEST_ROOT/userspace-reboot-d331-ambiguous.log"
grep -q -- '--board' "$TEST_ROOT/userspace-reboot-d331-ambiguous.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"
test ! -e "$D331_DUAL_WORK_DIR/context.json"

if "$PATCHER" fw userspace-reboot --work-dir "$D331_DUAL_WORK_DIR" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/userspace-reboot-d331-no-board-no-exp.log" 2>&1; then
    echo "fw userspace-reboot unexpectedly accepted 22H390 without --board or --experimental" >&2
    exit 1
fi
grep -q 'several boards' "$TEST_ROOT/userspace-reboot-d331-no-board-no-exp.log"
grep -q 'd331ap, d331pap' "$TEST_ROOT/userspace-reboot-d331-no-board-no-exp.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"
test ! -e "$D331_DUAL_WORK_DIR/context.json"

# 16. fw userspace-reboot --board d331ap (still experimental) WITHOUT --experimental is
#     refused before Python, even if LITER8_EXPERIMENTAL_WORKFLOW=1 is inherited.
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json" "$D331_DUAL_WORK_DIR/context.json"
if LITER8_EXPERIMENTAL_WORKFLOW=1 \
    "$PATCHER" fw userspace-reboot --work-dir "$D331_DUAL_WORK_DIR" --board d331ap \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/userspace-reboot-d331ap-no-exp.log" 2>&1; then
    echo "fw userspace-reboot --board d331ap unexpectedly accepted without --experimental" >&2
    exit 1
fi
grep -q 'firmware profile iphone11,4-d331ap-22H390 is experimental; rerun with --experimental' \
    "$TEST_ROOT/userspace-reboot-d331ap-no-exp.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"
test ! -e "$D331_DUAL_WORK_DIR/context.json"

# 17. fw userspace-reboot --board d331pap (reviewed, no --experimental required) dispatches to
#     device_userspace_reboot.py with LITER8_FW_ACTION=userspace-reboot,
#     LITER8_CHECK_ONLY unset, and context pointing to iphone11,6-d331pap-22H390.
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json" "$D331_DUAL_WORK_DIR/context.json"
LITER8_FRESH_TICKET=1 LITER8_AP_TICKET=/deliberately/stale.im4m \
    "$PATCHER" fw userspace-reboot --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" userspace-reboot-d331pap-default

# 18. fw userspace-reboot --board d331pap --check (no --experimental required) dispatches with
#     LITER8_CHECK_ONLY=1 and context pointing to iphone11,6-d331pap-22H390.
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json" "$D331_DUAL_WORK_DIR/context.json"
"$PATCHER" fw userspace-reboot --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --check \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" userspace-reboot-d331pap-check

# 19. --jb-mode defaults strictly to rootless (scrubbing inherited LITER8_JB_MODE=roothide)
#     and forwards roothide when --jb-mode roothide is explicitly passed on all 6 commands.
#     Inherited LITER8_PKG_MANAGER=both is simultaneously overridden to irisin on iOS 27
#     package-manager actions and scrubbed on non-package-manager actions.
for jb_action in bootstrap provision finalize setup-shell setup-debugger userspace-reboot; do
    rm -f "$WORK_DIR/stub-handoff.json"
    LITER8_JB_MODE=roothide LITER8_PKG_MANAGER=both "$PATCHER" fw "$jb_action" --work-dir "$WORK_DIR" \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff jb-mode "$jb_action" rootless

    rm -f "$WORK_DIR/stub-handoff.json"
    LITER8_JB_MODE=roothide "$PATCHER" fw "$jb_action" --jb-mode rootless --work-dir "$WORK_DIR" \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff jb-mode "$jb_action" rootless

    rm -f "$WORK_DIR/stub-handoff.json"
    "$PATCHER" fw "$jb_action" --jb-mode roothide --work-dir "$WORK_DIR" \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff jb-mode "$jb_action" roothide
done

# 20. fw get-boot --hybrid-ios27 is strictly opt-in, scrubs inherited
#     LITER8_HYBRID_IOS27=1, requires --experimental + --with-sep (no --tfp0),
#     refuses non-hybrid profiles before Python, and forwards LITER8_HYBRID_IOS27=1
#     only on an explicit registered hybrid boot profile (d331pap 22H390).
rm -f "$WORK_DIR/stub-handoff.json" "$WORK_DIR/context.json"
LITER8_HYBRID_IOS27=1 "$PATCHER" fw get-boot --work-dir "$WORK_DIR" \
    --ticket "$REAL_TICKET" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff get-boot-default "$REAL_TICKET"

rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json" "$D331_DUAL_WORK_DIR/context.json"
if "$PATCHER" fw get-boot --work-dir "$D331_DUAL_WORK_DIR" --board d331pap \
    --with-sep --hybrid-ios27 --fresh-ticket \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-hybrid-no-exp.log" 2>&1; then
    echo "fw get-boot --hybrid-ios27 unexpectedly accepted without --experimental" >&2
    exit 1
fi
grep -q 'requires --experimental' "$TEST_ROOT/get-boot-hybrid-no-exp.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"

if "$PATCHER" fw get-boot --work-dir "$D331_DUAL_WORK_DIR" --board d331pap \
    --experimental --hybrid-ios27 --fresh-ticket \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-hybrid-no-sep.log" 2>&1; then
    echo "fw get-boot --hybrid-ios27 unexpectedly accepted without --with-sep" >&2
    exit 1
fi
grep -q 'requires --with-sep' "$TEST_ROOT/get-boot-hybrid-no-sep.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"

if "$PATCHER" fw get-boot --work-dir "$D331_DUAL_WORK_DIR" --board d331pap \
    --experimental --with-sep --tfp0 --hybrid-ios27 --fresh-ticket \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-hybrid-tfp0.log" 2>&1; then
    echo "fw get-boot --hybrid-ios27 unexpectedly accepted --tfp0" >&2
    exit 1
fi
grep -q 'cannot be combined with --tfp0' "$TEST_ROOT/get-boot-hybrid-tfp0.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"

rm -f "$WORK_DIR/stub-handoff.json" "$WORK_DIR/context.json"
if "$PATCHER" fw get-boot --work-dir "$WORK_DIR" \
    --experimental --with-sep --hybrid-ios27 --ticket "$REAL_TICKET" \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-hybrid-n104ap.log" 2>&1; then
    echo "fw get-boot --hybrid-ios27 unexpectedly accepted non-hybrid n104ap profile" >&2
    exit 1
fi
grep -q 'not supported for firmware profile' "$TEST_ROOT/get-boot-hybrid-n104ap.log"
test ! -e "$WORK_DIR/stub-handoff.json"

if "$PATCHER" fw get-boot --work-dir "$D331_DUAL_WORK_DIR" --board d331ap \
    --experimental --with-sep --hybrid-ios27 --fresh-ticket \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR" \
    > "$TEST_ROOT/get-boot-hybrid-d331ap.log" 2>&1; then
    echo "fw get-boot --hybrid-ios27 unexpectedly accepted non-hybrid d331ap board" >&2
    exit 1
fi
grep -q 'not supported for firmware profile iphone11,4-d331ap-22H390' "$TEST_ROOT/get-boot-hybrid-d331ap.log"
test ! -e "$D331_DUAL_WORK_DIR/stub-handoff.json"

rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json" "$D331_DUAL_WORK_DIR/context.json"
"$PATCHER" fw get-boot --work-dir "$D331_DUAL_WORK_DIR" --board d331pap \
    --experimental --with-sep --hybrid-ios27 --fresh-ticket \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" get-boot-hybrid-ios27

# 21. --pkg-manager defaults, scrubbing, and explicit forwarding:
#     - On iOS 27 (WORK_DIR), omitted --pkg-manager resolves to irisin (overriding inherited env),
#       and explicit --pkg-manager sileo|irisin|both forwards the exact choice.
for pkg_action in bootstrap provision finalize; do
    rm -f "$WORK_DIR/stub-handoff.json"
    LITER8_PKG_MANAGER=sileo "$PATCHER" fw "$pkg_action" --work-dir "$WORK_DIR" \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff pkg-manager "$pkg_action" irisin

    for pkg_val in sileo irisin both; do
        rm -f "$WORK_DIR/stub-handoff.json"
        "$PATCHER" fw "$pkg_action" --pkg-manager "$pkg_val" --work-dir "$WORK_DIR" \
            --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
        assert_handoff pkg-manager "$pkg_action" "$pkg_val"
    done
done

#     - On homogeneous iOS 18 22H390 (no hybrid boot manifest), omitted --pkg-manager
#       resolves to sileo (overriding inherited LITER8_PKG_MANAGER=both), and explicit
#       --pkg-manager forwards the exact choice.
rm -rf "$D331_DUAL_WORK_DIR/Ramdisk"
for pkg_action in bootstrap provision finalize; do
    rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
    LITER8_PKG_MANAGER=both "$PATCHER" fw "$pkg_action" --work-dir "$D331_DUAL_WORK_DIR" \
        --board d331pap --experimental \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager "$pkg_action" sileo

    for pkg_val in irisin sileo both; do
        rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
        "$PATCHER" fw "$pkg_action" --pkg-manager "$pkg_val" --work-dir "$D331_DUAL_WORK_DIR" \
            --board d331pap --experimental \
            --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
        assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager "$pkg_action" "$pkg_val"
    done
done

#     - A non-hybrid Ramdisk/liter8-boot.json (kernelPlan: boot-sep) keeps iOS 18 default sileo.
mkdir -p "$D331_DUAL_WORK_DIR/Ramdisk"
printf '{"schema": 2, "kernelPlan": "boot-sep"}\n' > "$D331_DUAL_WORK_DIR/Ramdisk/liter8-boot.json"
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
LITER8_PKG_MANAGER=both "$PATCHER" fw provision --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager provision sileo

#     - A hybrid Ramdisk/liter8-boot.json (kernelPlan: boot-hybrid-sep) flips the iOS 18
#       boot-profile default for bootstrap/provision/finalize to irisin, while explicit
#       --pkg-manager still wins and unrelated actions still scrub LITER8_PKG_MANAGER.
printf '{"schema": 2, "kernelPlan": "boot-hybrid-sep"}\n' > "$D331_DUAL_WORK_DIR/Ramdisk/liter8-boot.json"
for pkg_action in bootstrap provision finalize; do
    rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
    LITER8_PKG_MANAGER=sileo "$PATCHER" fw "$pkg_action" --work-dir "$D331_DUAL_WORK_DIR" \
        --board d331pap --experimental \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager "$pkg_action" irisin
done

#     - After fw get-rd overwrites Ramdisk/liter8-boot.json with mode=restore, fallback
#       manifests under hybrid-bundle/ or boot/liter8-boot.json keep default irisin.
printf '{"schema": 2, "mode": "restore"}\n' > "$D331_DUAL_WORK_DIR/Ramdisk/liter8-boot.json"
mkdir -p "$D331_DUAL_WORK_DIR/hybrid-bundle"
printf '{"schema": 1}\n' > "$D331_DUAL_WORK_DIR/hybrid-bundle/hybrid-bundle.json"
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
"$PATCHER" fw provision --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager provision irisin
rm -rf "$D331_DUAL_WORK_DIR/hybrid-bundle"
mkdir -p "$D331_DUAL_WORK_DIR/boot"
printf '{"schema": 2, "kernelPlan": "boot-hybrid-sep"}\n' > "$D331_DUAL_WORK_DIR/boot/liter8-boot.json"
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
"$PATCHER" fw provision --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager provision irisin
rm -rf "$D331_DUAL_WORK_DIR/boot"
printf '{"schema": 2, "kernelPlan": "boot-hybrid-sep"}\n' > "$D331_DUAL_WORK_DIR/Ramdisk/liter8-boot.json"
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
"$PATCHER" fw provision --pkg-manager both --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager provision both

for non_pkg_action in setup-shell setup-debugger userspace-reboot; do
    rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
    LITER8_PKG_MANAGER=both "$PATCHER" fw "$non_pkg_action" --work-dir "$D331_DUAL_WORK_DIR" \
        --board d331pap --experimental \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager-scrubbed "$non_pkg_action"
done
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
LITER8_PKG_MANAGER=both "$PATCHER" fw get-boot --fresh-ticket --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" pkg-manager-scrubbed get-boot

# 22. fw hybrid-provision forwards --pkg-manager (defaulting to irisin) and
#     --jb-mode (defaulting to rootless, scrubbing inherited LITER8_JB_MODE=roothide).
rm -rf "$D331_DUAL_WORK_DIR/Ramdisk"
rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
LITER8_JB_MODE=roothide LITER8_PKG_MANAGER=sileo \
    "$PATCHER" fw hybrid-provision --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental --rollback \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" hybrid-provision rootless irisin

rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
"$PATCHER" fw hybrid-provision --work-dir "$D331_DUAL_WORK_DIR" \
    --board d331pap --experimental --hybrid-bundle "$TEST_ROOT/fake-hybrid-bundle" \
    --jb-mode roothide \
    --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
assert_handoff_in "$D331_DUAL_WORK_DIR" hybrid-provision roothide irisin

for pkg_val in sileo irisin both; do
    rm -f "$D331_DUAL_WORK_DIR/stub-handoff.json"
    "$PATCHER" fw hybrid-provision --work-dir "$D331_DUAL_WORK_DIR" \
        --board d331pap --experimental --rollback \
        --jb-mode roothide --pkg-manager "$pkg_val" \
        --python /usr/bin/python3 --resource-dir "$RESOURCE_DIR"
    assert_handoff_in "$D331_DUAL_WORK_DIR" hybrid-provision roothide "$pkg_val"
done

echo "fw workflow integration: passed"
