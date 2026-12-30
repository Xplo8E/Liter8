#!/usr/bin/env python3
"""Focused tests for the generic Python/Swift workflow boundary."""

# The workflow modules live in scripts/ and are imported after the
# sys.path.insert below, so only the interpreter can resolve them.
# pyright: reportMissingImports=false

import copy
import json
import re
import hashlib
import io
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.request
from urllib.parse import quote_from_bytes
from collections.abc import Callable
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import liter8_workflow  # noqa: E402
from liter8_workflow import Context, WorkflowError, run, runnable_tool  # noqa: E402
import measure_guards  # noqa: E402
from boot_artifacts import (  # noqa: E402
    PASSTHROUGH_IMG4,
    build_normal_boot,
    devicetree_plan,
    has_txm,
    normal_boot_plans,
    publish_directory,
    selected_passthrough,
    ticket_from_environment,
    write_boot_manifest,
)
# What the j171aap profile will declare: A12/PPL, no SPTM and so no PMP or WCH.
J171AAP_OPTIONAL = frozenset({"Ap,SecurePageTableMonitor", "PMP", "WCHFirmwareUpdater"})

from device_boot import (  # noqa: E402
    _warn_if_host_tool_failed,
    boot as boot_device,
    selected_firmware_sequence,
    validate_boot_set,
)
import device_provision  # noqa: E402
from device_provision import (  # noqa: E402
    BOOTSTRAP_SHA256,
    OSLOG_SHA256,
    SSHRD_PAYLOAD_SHA256,
    prepared_rootfs,
    prepare_runtime,
)
import sshrd  # noqa: E402
from sshrd import REVIEWED_PAYLOAD_SHA256, build_sshrd, sha256_file  # noqa: E402
from restore_cfw import managed_tss_proxy, restore_log_path, stage  # noqa: E402
from tss_proxy import inject_euicc  # noqa: E402
from apticket import (  # noqa: E402
    capture_from_debug_log,
    ticket_from_tss_response,
    tickets_from_debug_log,
    validate_im4m,
)
import rootfs as rootfs_workflow  # noqa: E402

DEVICE = SCRIPTS.parent / "device"
sys.path.insert(0, str(DEVICE))
from userland_fixups import (  # noqa: E402
    SCREEN_TIME_LABELS,
    build_binary,
    entitlements,
    screen_time,
    signing_identifier,
)
from patch_setup import discover_targets  # noqa: E402
from apfs_role import volume_for_role  # noqa: E402
from patch_watchdogd_job import (  # noqa: E402
    CACHE_KEY as WATCHDOGD_CACHE_KEY,
    EXPECTED_MACH_SERVICES,
    REMOVED_POLICY,
    JobShapeError,
    apply_mitigation,
    policy_state,
    remove_mitigation,
    watchdogd_job_is_mitigated,
)
from add_ddi_services import (  # noqa: E402
    CACHE_KEY as DDI_CACHE_KEY,
    DDI_SERVICES_JOB,
    DDI_WATCHER,
    JobShapeError as DDIJobShapeError,
    apply_job as apply_ddi_job,
    remove_job as remove_ddi_job,
    validate_document as validate_ddi_document,
)


def default_step_set(source: str, pattern: str) -> set[str]:
    """Return the components a shell script runs when given no arguments.

    These sets used to be asserted as a pinned substring of the assignment, so
    inserting any unrelated step in the middle failed a test about a different
    component entirely. Membership is what the tests actually mean.
    """
    match = re.search(pattern, source, re.MULTILINE)
    if match is None:
        raise AssertionError(f"no default step assignment matching {pattern}")
    return set(match.group(1).split())


def build_synthetic_setup_binary(method_count: int) -> bytes:
    """Assemble a thin arm64e Mach-O with `method_count` Setup targets."""
    base = 0x100000000
    mov_w0_0 = 0x52800000
    ret = 0xD65F03C0
    class_stride = 0x58
    selector = b"controllerNeedsToRun" if method_count > 0 else b"otherSelector"
    encoding = b"B16@0:8"
    class_count = max(method_count, 1)
    names = [f"BuddyFixture{i}Controller".encode() for i in range(class_count)]

    def align(value: int, boundary: int = 8) -> int:
        return (value + boundary - 1) // boundary * boundary

    methname_size = align(len(selector) + 1 + sum(len(name) + 1 for name in names))
    sizes = {
        "__text": 8 * class_count,
        "__objc_methlist": 24 * class_count,
        "__objc_methname": methname_size,
        "__objc_methtype": 16,
        "__objc_classlist": 8 * class_count,
        "__objc_data": class_stride * class_count,
    }
    sections = (
        ("__TEXT", "__text"),
        ("__TEXT", "__objc_methlist"),
        ("__TEXT", "__objc_methname"),
        ("__TEXT", "__objc_methtype"),
        ("__DATA_CONST", "__objc_classlist"),
        ("__DATA_CONST", "__objc_data"),
    )
    segments = ("__TEXT", "__DATA_CONST")
    counts = {"__TEXT": 4, "__DATA_CONST": 2}
    offsets: dict[str, int] = {}
    cursor = align(32 + sum(72 + 80 * counts[segment] for segment in segments), 16)
    for _, name in sections:
        offsets[name] = cursor
        cursor = align(cursor + sizes[name])

    methname = bytearray(sizes["__objc_methname"])
    methname[: len(selector) + 1] = selector + b"\x00"
    name_at: list[int] = []
    slot = len(selector) + 1
    for name in names:
        name_at.append(slot)
        methname[slot : slot + len(name) + 1] = name + b"\x00"
        slot += len(name) + 1

    text = struct.pack("<II", mov_w0_0, ret) * class_count
    methlist = bytearray(sizes["__objc_methlist"])
    classlist = bytearray(sizes["__objc_classlist"])
    data = bytearray(sizes["__objc_data"])

    for index in range(class_count):
        list_offset = 24 * index
        entry_va = base + offsets["__objc_methlist"] + list_offset + 8
        selector_slot_va = base + offsets["__objc_data"] + class_stride * index + 0x50
        implementation_va = base + offsets["__text"] + 8 * index
        types_va = base + offsets["__objc_methtype"]

        struct.pack_into("<II", methlist, list_offset, 0x8000000C, 1)
        struct.pack_into(
            "<iii",
            methlist,
            list_offset + 8,
            selector_slot_va - entry_va,
            types_va - (entry_va + 4),
            implementation_va - (entry_va + 8),
        )

        class_va = base + offsets["__objc_data"] + class_stride * index
        row = class_stride * index
        struct.pack_into("<Q", data, row + 0x20, (class_va + 0x28) - base)
        struct.pack_into(
            "<Q",
            data,
            row + 0x28 + 0x18,
            (base + offsets["__objc_methname"] + name_at[index]) - base,
        )
        struct.pack_into(
            "<Q",
            data,
            row + 0x28 + 0x20,
            (base + offsets["__objc_methlist"] + list_offset) - base,
        )
        struct.pack_into("<Q", data, row + 0x50, (base + offsets["__objc_methname"]) - base)
        struct.pack_into("<Q", classlist, 8 * index, class_va - base)

    blobs = {
        "__text": text,
        "__objc_methlist": bytes(methlist),
        "__objc_methname": bytes(methname),
        "__objc_methtype": encoding + b"\x00",
        "__objc_classlist": bytes(classlist),
        "__objc_data": bytes(data),
    }

    image = bytearray(cursor)
    struct.pack_into("<IiiII", image, 0, 0xFEEDFACF, 0x0100000C, 0, 2, len(segments))
    command = 32
    for segment in segments:
        members = [(seg, name) for seg, name in sections if seg == segment]
        start = min(offsets[name] for _, name in members)
        end = max(offsets[name] + len(blobs[name]) for _, name in members)
        size = 72 + 80 * len(members)
        struct.pack_into("<II", image, command, 0x19, size)
        image[command + 8 : command + 24] = segment.encode().ljust(16, b"\x00")
        struct.pack_into(
            "<QQQQiiII",
            image,
            command + 24,
            base + start,
            end - start,
            start,
            end - start,
            7,
            5,
            len(members),
            0,
        )
        section_offset = command + 72
        for _, name in members:
            blob = blobs[name]
            image[section_offset : section_offset + 16] = name.encode().ljust(16, b"\x00")[:16]
            image[section_offset + 16 : section_offset + 32] = segment.encode().ljust(16, b"\x00")
            struct.pack_into("<QQ", image, section_offset + 32, base + offsets[name], len(blob))
            struct.pack_into("<IIIIII", image, section_offset + 48, offsets[name], 3, 0, 0, 0, 0)
            section_offset += 80
        command += size
    for name, blob in blobs.items():
        image[offsets[name] : offsets[name] + len(blob)] = blob
    return bytes(image)


class FakeSigner:
    """Stand-in for scripts/fresh_ticket.py at the device_boot boundary."""

    def __init__(self, ap_nonce: str = "ab" * 32, sep_nonce: str | None = "cd" * 16,
                 nonces: list[str] | None = None, ticket_error: Exception | None = None,
                 ticket_error_after: int = 0):
        self.ap_nonce = ap_nonce
        self.sep_nonce = sep_nonce
        self.nonces = list(nonces or [])
        self.ticket_error = ticket_error
        self.ticket_error_after = ticket_error_after
        self.reads = 0
        self.events: list[tuple] = []
        self.ticket_requests: list[tuple] = []
        self.identities: list[dict | None] = []
        self.modes: list[str] = []
        self.euicc_retry = True
        self.nonce_waits: list[float] = []

    def _next_nonce(self):
        """One `irecovery -q` worth of device state."""
        self.reads += 1
        nonce = self.nonces.pop(0) if self.nonces else self.ap_nonce
        self.events.append(("nonce", nonce))
        return nonce

    def read_device_identity(self, _irecovery, *, wait_seconds=0.0):
        nonce = self._next_nonce()
        return {"ap_nonce": nonce, "sep_nonce": self.sep_nonce, "ecid": 1234}

    # Mirrors fresh_ticket.QUERY_WAIT_SECONDS, which device_boot passes in.
    QUERY_WAIT_SECONDS = 20.0

    def read_sep_nonce(self, _irecovery):
        return self.sep_nonce

    def read_ap_nonce(self, _irecovery, wait_seconds=0.0):
        self.nonce_waits.append(wait_seconds)
        return self._next_nonce()

    def build_identity_from_manifest(self, _context):
        return {"Info": {}, "Manifest": {}}

    def managed_tss_proxy(self, _context, *, euicc_retry=True):
        self.euicc_retry = euicc_retry
        return contextmanager(lambda: (yield "http://127.0.0.1:1"))()

    def request_ticket(self, _context, *, ap_nonce, sep_nonce, proxy_url, build_identity,
                       identity=None, mode="restore"):
        self.events.append(("mint", ap_nonce))
        self.identities.append(identity)
        self.modes.append(mode)
        if self.ticket_error is not None and len(self.ticket_requests) >= self.ticket_error_after:
            raise self.ticket_error
        self.ticket_requests.append((ap_nonce, sep_nonce, proxy_url))
        return b"ticket"


class FixtureContext:
    """The parts of `Context` the manifest and boot boundaries touch."""

    profile_id: str
    work: Path
    state: Path
    source: Path
    liter8: Path
    components: dict[str, str]
    normal_boot_static_trust_cache: bool
    optional_passthrough_firmware: frozenset[str]
    restore_boot_arguments: str
    normal_boot_arguments: str = "-v fixture"
    normal_ibss_additional_plans: tuple[str, ...] = ()
    restore_ibss_additional_plans: tuple[str, ...] = ()
    preserve_im4p_compression: bool = False
    component: "Callable[..., Path]"
    extract_im4p: "Callable[..., object]"
    repack_im4p: "Callable[..., object]"
    apply: "Callable[..., object]"

    def __init__(self, **fields):
        self.__dict__.update(fields)


class APFSRoleTests(unittest.TestCase):
    def test_preboot_is_selected_by_role_instead_of_partition_number(self):
        registry = '''+-o Preboot@5 <class AppleAPFSVolume, id 1>
          "Role" = ("Preboot")
          "BSD Name" = "disk1s5"
        +-o Update@6 <class AppleAPFSVolume, id 2>
          "Role" = ("Update")
          "BSD Name" = "disk1s6"
        '''
        self.assertEqual(volume_for_role(registry, "Preboot"), "/dev/disk1s5")
        colored = registry.replace('"Role"', '\x1b[0;31m"Role"')
        self.assertEqual(volume_for_role(colored, "Preboot"), "/dev/disk1s5")

    def test_missing_ambiguous_or_unsafe_role_is_rejected(self):
        volume = '''+-o Preboot@5 <class AppleAPFSVolume, id 1>
          "Role" = ("Preboot")
          "BSD Name" = "disk1s5"
        '''
        for registry in ("", volume + volume, volume.replace("disk1s5", "disk1s5;reboot")):
            with self.assertRaises(ValueError):
                volume_for_role(registry, "Preboot")


class DeveloperDiskImageJobTests(unittest.TestCase):
    def document(self):
        return {
            "VersionNumber": 7,
            "AppExtensions": {},
            "SystemLibraryTreeState": {},
            "LaunchDaemons": {
                "/System/Library/LaunchDaemons/com.apple.fixture.plist": {
                    "Label": "com.apple.fixture"
                },
            },
        }

    def test_job_bootstraps_the_fixed_system_domain_directory_on_mount(self):
        self.assertEqual(
            DDI_SERVICES_JOB["ProgramArguments"],
            [DDI_WATCHER],
        )
        self.assertTrue(DDI_SERVICES_JOB["RunAtLoad"])
        self.assertEqual(DDI_SERVICES_JOB["KeepAlive"], {"SuccessfulExit": False})
        self.assertNotIn("StartOnMount", DDI_SERVICES_JOB)

    def test_apply_and_remove_preserve_unrelated_jobs(self):
        document = self.document()
        before = copy.deepcopy(document)
        validate_ddi_document(document, expected_pristine=1)
        self.assertTrue(apply_ddi_job(document))
        self.assertEqual(document["LaunchDaemons"][DDI_CACHE_KEY], DDI_SERVICES_JOB)
        self.assertEqual(
            document["LaunchDaemons"]["/System/Library/LaunchDaemons/com.apple.fixture.plist"],
            before["LaunchDaemons"]["/System/Library/LaunchDaemons/com.apple.fixture.plist"],
        )
        validate_ddi_document(document, expected_pristine=1)
        self.assertFalse(apply_ddi_job(document))
        self.assertTrue(remove_ddi_job(document))
        self.assertEqual(document, before)

    def test_existing_modified_job_fails_closed(self):
        document = self.document()
        document["LaunchDaemons"][DDI_CACHE_KEY] = {"Label": "unexpected"}
        with self.assertRaisesRegex(DDIJobShapeError, "unexpected job definition"):
            apply_ddi_job(document)

    def test_unknown_extra_job_fails_profile_count_guard(self):
        document = self.document()
        document["LaunchDaemons"]["/tmp/unreviewed.plist"] = {"Label": "unreviewed"}
        with self.assertRaisesRegex(DDIJobShapeError, "expected 1"):
            validate_ddi_document(document, expected_pristine=1)

    def test_boot_helper_is_built_installed_verified_and_run(self):
        builder = (DEVICE / "fetch_payloads.sh").read_text()
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        jbboot = (DEVICE / "boot/jbboot.sh").read_text()
        self.assertIn("cd boothelper", builder)
        self.assertIn("put boothelper/l8boot /mnt1/usr/local/bin/l8boot.usbl8r-new", provisioner)
        self.assertIn("l8boot readback hash mismatch", provisioner)
        self.assertIn('note "l8boot System"', provisioner)
        # The job execs pfwatch and never returns, so l8boot has to come first.
        self.assertLess(jbboot.index('"$L8BOOT" >>'), jbboot.index('exec "$PFWATCH"'))

    def test_cache_build_and_device_verification_require_the_job(self):
        builder = (DEVICE / "fetch_payloads.sh").read_text()
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        watcher = (DEVICE / "ddiwatch/ddiwatch.c").read_text()
        self.assertIn("./add_ddi_services.py", builder)
        self.assertIn("cd ddiwatch", builder)
        self.assertIn("LAUNCHD_CACHE_DAEMONS + 3", builder)
        self.assertIn("com.liter8.ddi-services", provisioner)
        self.assertIn("ddiwatch readback hash mismatch", provisioner)
        self.assertIn("LAUNCHD_CACHE_DAEMONS + 3", provisioner)
        self.assertIn("com.apple.coredevice.dtdeviceinfod.plist", watcher)
        self.assertIn("usleep(250000)", watcher)
        self.assertIn("services_registered()", watcher)


class WatchdogdJobPatchTests(unittest.TestCase):
    def job(self):
        return {
            "Label": "com.apple.watchdogd",
            "ProgramArguments": ["/usr/libexec/watchdogd"],
            "MachServices": {
                **EXPECTED_MACH_SERVICES,
                "com.apple.future-service": {"ResetAtClose": True},
            },
            "AlwaysSIGTERMOnShutdown": True,
            "EnablePressuredExit": False,
            "EnableTransactions": True,
            "ExitTimeOut": 15,
            "POSIXSpawnType": "Interactive",
            **copy.deepcopy(REMOVED_POLICY),
        }

    def document(self):
        return {
            "VersionNumber": 7,
            "LaunchDaemons": {
                WATCHDOGD_CACHE_KEY: self.job(),
                "/System/Library/LaunchDaemons/com.apple.logd.plist": {
                    "Label": "com.apple.logd"
                },
            },
        }

    def test_apply_removes_only_the_three_crash_loop_policies(self):
        document = self.document()
        before = copy.deepcopy(document)
        self.assertTrue(apply_mitigation(document))

        job = document["LaunchDaemons"][WATCHDOGD_CACHE_KEY]
        for key in REMOVED_POLICY:
            self.assertNotIn(key, job)
        self.assertEqual(
            job["MachServices"],
            before["LaunchDaemons"][WATCHDOGD_CACHE_KEY]["MachServices"],
        )
        self.assertEqual(
            document["LaunchDaemons"]["/System/Library/LaunchDaemons/com.apple.logd.plist"],
            before["LaunchDaemons"]["/System/Library/LaunchDaemons/com.apple.logd.plist"],
        )
        self.assertTrue(watchdogd_job_is_mitigated(document))
        self.assertFalse(apply_mitigation(document))

    def test_remove_restores_the_reviewed_stock_policy(self):
        document = self.document()
        original = copy.deepcopy(document)
        apply_mitigation(document)
        self.assertTrue(remove_mitigation(document))
        self.assertEqual(document, original)
        self.assertEqual(
            policy_state(document["LaunchDaemons"][WATCHDOGD_CACHE_KEY]), "stock"
        )

    def test_mixed_or_unknown_policy_fails_closed(self):
        document = self.document()
        del document["LaunchDaemons"][WATCHDOGD_CACHE_KEY]["KeepAlive"]
        with self.assertRaisesRegex(JobShapeError, "neither reviewed stock nor mitigated"):
            apply_mitigation(document)

    def test_wrong_program_fails_closed(self):
        document = self.document()
        document["LaunchDaemons"][WATCHDOGD_CACHE_KEY]["ProgramArguments"] = [
            "/tmp/not-watchdogd"
        ]
        with self.assertRaisesRegex(JobShapeError, "ProgramArguments"):
            apply_mitigation(document)

    def test_ios18_mach_services_without_unblock_succeeds(self):
        document = self.document()
        document["LaunchDaemons"][WATCHDOGD_CACHE_KEY]["MachServices"] = {
            "com.apple.watchdogd.optin.registration": True,
        }
        original = copy.deepcopy(document)
        self.assertTrue(apply_mitigation(document))
        self.assertTrue(watchdogd_job_is_mitigated(document))
        self.assertTrue(remove_mitigation(document))
        self.assertEqual(document, original)

    def test_malformed_optional_unblock_service_fails_closed(self):
        document = self.document()
        document["LaunchDaemons"][WATCHDOGD_CACHE_KEY]["MachServices"] = {
            "com.apple.watchdogd.optin.registration": True,
            "com.apple.unblock": False,
        }
        with self.assertRaisesRegex(JobShapeError, "com.apple.unblock"):
            apply_mitigation(document)


class HostStatusTests(unittest.TestCase):
    def test_nonzero_status_warns_that_device_status_is_unverified(self):
        for returncode in (23, -15):
            with self.subTest(returncode=returncode):
                errors = io.StringIO()
                with redirect_stderr(errors):
                    _warn_if_host_tool_failed(returncode)
                self.assertIn("reported an error", errors.getvalue())
                self.assertIn("Device status is unverified", errors.getvalue())

    def test_zero_status_does_not_warn(self):
        errors = io.StringIO()
        with redirect_stderr(errors):
            _warn_if_host_tool_failed(0)
        self.assertEqual(errors.getvalue(), "")


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.work = self.root / "work"
        self.source = self.root / "source"
        self.resources = self.root / "resources"
        self.liter8 = self.root / "liter8"
        self.work.mkdir()
        self.source.mkdir()
        self.resources.mkdir()
        self.liter8.touch()
        self.context_file = self.work / "context.json"
        self.context_file.write_text(json.dumps({
            "schema": 3,
            "profileID": "fixture-profile",
            "sourceRoot": str(self.source),
            "components": {"iBSS": "Firmware/dfu/iBSS.im4p"},
            "bootPlan": {
                "normalIBSSAdditionalPlans": ["ibss-skip-display-init"],
                "restoreIBSSAdditionalPlans": ["ibss-skip-display-init"],
                "preservesIM4PCompression": False,
                "normalBootUsesStaticTrustCache": False,
                "patchesRestoreIBEC": False,
                "optionalPassthroughFirmware": [],
            },
            "bootArguments": {
                "restore": "rd=md0 -v fixture",
                "normal": "-v fixture",
            },
            "tss": {
                "productType": "iPhone12,1",
                "deviceClass": "n104ap",
                "boardID": 26,
                "chipID": 0x8030,
                "build": "22H390",
                "productVersion": "18.7.12",
            },
        }))
        self.environment = {
            "LITER8_CONTEXT": str(self.context_file),
            "LITER8_SELF": str(self.liter8),
            "LITER8_RESOURCE_DIR": str(self.resources),
        }

    def tearDown(self):
        self.temporary.cleanup()

    def test_loads_manifest_component_without_build_specific_names(self):
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                context = Context.load()
            self.assertEqual(
                context.component("iBSS"),
                (self.source / "Firmware/dfu/iBSS.im4p").resolve(),
            )
            self.assertEqual(
                context.normal_ibss_additional_plans,
                ("ibss-skip-display-init",),
            )
            self.assertEqual(
                context.restore_ibss_additional_plans,
                ("ibss-skip-display-init",),
            )
            # Both literals and the TSS identity are what boot-time tickets
            # are built from; none of them may be defaulted in Python.
            self.assertEqual(context.restore_boot_arguments, "rd=md0 -v fixture")
            self.assertEqual(context.normal_boot_arguments, "-v fixture")
            self.assertEqual(context.tss["deviceClass"], "n104ap")
            self.assertEqual(context.tss["boardID"], 26)
            self.assertEqual(context.tss["chipID"], 0x8030)
        finally:
            os.chdir(previous)

    def test_rejects_context_without_normal_boot_argument_literal(self):
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            for bad_normal in (None, "", "   ", 123):
                document = json.loads(self.context_file.read_text())
                if bad_normal is None:
                    del document["bootArguments"]["normal"]
                else:
                    document["bootArguments"]["normal"] = bad_normal
                self.context_file.write_text(json.dumps(document))
                with self.subTest(normal=bad_normal):
                    with patch.dict(os.environ, self.environment, clear=True):
                        with self.assertRaisesRegex(WorkflowError, "no normal literal"):
                            Context.load()
        finally:
            os.chdir(previous)

    def test_rejects_context_without_boot_argument_literals(self):
        """An old launcher must fail, not fall back to a Python literal."""
        document = json.loads(self.context_file.read_text())
        del document["bootArguments"]
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                with self.assertRaisesRegex(WorkflowError, "no boot-argument literals"):
                    Context.load()
        finally:
            os.chdir(previous)

    def test_rejects_a_tss_identity_that_is_not_the_selected_profile(self):
        """A string board id would sign a manifest for no device at all."""
        document = json.loads(self.context_file.read_text())
        document["tss"]["boardID"] = "26"
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                with self.assertRaisesRegex(WorkflowError, "no boardID"):
                    Context.load()
        finally:
            os.chdir(previous)

    def test_rejects_context_without_reviewed_boot_plan(self):
        document = json.loads(self.context_file.read_text())
        del document["bootPlan"]
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                with self.assertRaisesRegex(WorkflowError, "no reviewed boot plan"):
                    Context.load()
        finally:
            os.chdir(previous)

    def test_rejects_boot_plan_without_compression_policy(self):
        document = json.loads(self.context_file.read_text())
        del document["bootPlan"]["preservesIM4PCompression"]
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                with self.assertRaisesRegex(WorkflowError, "no IM4P compression policy"):
                    Context.load()
        finally:
            os.chdir(previous)

    def test_compression_policy_reaches_apply_and_repack(self):
        document = json.loads(self.context_file.read_text())
        document["bootPlan"]["preservesIM4PCompression"] = True
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                context = Context.load()
            self.assertTrue(context.preserve_im4p_compression)
            target = self.work / "kernel.im4p"
            target.write_bytes(b"pristine")
            commands = []

            def fake_run(command, **_):
                commands.append([str(part) for part in command])
                if command[1] == "apply":
                    Path(command[5]).write_bytes(b"patched")

            with (
                patch("liter8_workflow.run", side_effect=fake_run),
                patch.object(Context, "record_hash"),
            ):
                context.apply("kernel", "restore", target, record_name="kernel",
                              capture_records=False)
                context.repack_im4p(target, self.work / "raw", self.work / "out.im4p")
            self.assertEqual([command[-1] for command in commands],
                             ["--preserve-compression"] * 2)
        finally:
            os.chdir(previous)

    def test_carries_a_non_empty_optional_passthrough_list_into_the_boot_chain(self):
        """The d331 profiles are the registry's first non-empty optional list.

        Every older profile carries `[]`, so an encoder or loader that dropped
        the field would still pass every existing test. This loads the literal
        two names the Swift side writes, checks the empty default through the
        same loader, and then feeds each loaded value to the boot chain: the
        two names must be omitted from a d331-shaped identity, and the empty
        set must be refused naming both.
        """
        document = json.loads(self.context_file.read_text())
        document["bootPlan"]["optionalPassthroughFirmware"] = [
            "Ap,SecurePageTableMonitor",
            "PMP",
        ]
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                d331_context = Context.load()
                self.assertEqual(
                    d331_context.optional_passthrough_firmware,
                    frozenset({"Ap,SecurePageTableMonitor", "PMP"}),
                )
                document["bootPlan"]["optionalPassthroughFirmware"] = []
                self.context_file.write_text(json.dumps(document))
                empty_context = Context.load()
            self.assertEqual(empty_context.optional_passthrough_firmware, frozenset())
            d331 = {
                name: f"Firmware/{name}.im4p" for name in (
                    "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                    "RestoreTrustCache", "SIO", "WCHFirmwareUpdater", "SEP",
                )
            }
            selected = [
                name for name, _, _ in selected_firmware_sequence(
                    d331, "normal",
                    optional_firmware=d331_context.optional_passthrough_firmware,
                )
            ]
            # 10 passthrough images are selected from this identity; 9 reach the
            # uploaded chain because SEP is sent separately after DeviceTree.
            self.assertEqual(
                len(selected_passthrough(
                    d331, "normal",
                    optional_firmware=d331_context.optional_passthrough_firmware,
                )),
                10,
            )
            self.assertEqual(len(selected), 9)
            self.assertIn("WCH.img4", selected)
            self.assertNotIn("SPTM.img4", selected)
            self.assertNotIn("PMP.img4", selected)
            with self.assertRaisesRegex(
                WorkflowError,
                "missing required boot firmware: Ap,SecurePageTableMonitor, PMP",
            ):
                selected_firmware_sequence(
                    d331, "normal",
                    optional_firmware=empty_context.optional_passthrough_firmware,
                )
        finally:
            os.chdir(previous)

    def test_rejects_unknown_hardware_boot_plan(self):
        document = json.loads(self.context_file.read_text())
        document["bootPlan"]["normalIBSSAdditionalPlans"] = ["unknown-board-patch"]
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                with self.assertRaisesRegex(WorkflowError, "unsupported normal iBSS plans"):
                    Context.load()
        finally:
            os.chdir(previous)

    def test_rejects_context_path_that_escapes_firmware_tree(self):
        document = json.loads(self.context_file.read_text())
        document["components"]["iBSS"] = "../outside.im4p"
        self.context_file.write_text(json.dumps(document))
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                context = Context.load()
            with self.assertRaises(WorkflowError):
                context.component("iBSS")
        finally:
            os.chdir(previous)

    def test_records_exact_artifact_hash(self):
        artifact = self.work / "patched.im4p"
        artifact.write_bytes(b"patched firmware")
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                context = Context.load()
                context.record_hash(artifact, "kernel-restore")
            digest = (self.work / "artifact-hashes/kernel-restore.sha256")
            self.assertEqual(
                digest.read_text().strip(),
                "069e3b50f8d711e4f139628e6f401c6a570d478655fa7fb1b3d63edf8b340aa6",
            )
            self.assertFalse(
                (self.work / ".liter8").exists(),
                "an explicit work directory must not gain a nested .liter8",
            )
        finally:
            os.chdir(previous)

    def test_cfw_uses_an_atomic_writable_clone(self):
        """A CFW tree must not require a second physical 10-GB copy."""
        source_file = self.source / "large-firmware-image"
        source_file.write_bytes(b"firmware" * 1024)
        source_file.chmod(0o444)
        context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=self.resources,
        )

        with redirect_stdout(io.StringIO()):
            context.prepare_cfw()
        cloned_file = context.cfw / source_file.name
        self.assertEqual(cloned_file.read_bytes(), source_file.read_bytes())
        self.assertTrue(cloned_file.stat().st_mode & 0o200)
        self.assertTrue((context.cfw / ".copy-complete").is_file())

        # The clone becomes independent on first write, while a rerun trusts
        # only the profile/source-bound completion marker.
        cloned_file.write_bytes(b"patched")
        self.assertNotEqual(cloned_file.read_bytes(), source_file.read_bytes())
        with redirect_stdout(io.StringIO()):
            context.prepare_cfw()

    def test_atomic_patch_does_not_double_dot_hidden_intermediate(self):
        target = self.work / ".DeviceTree.im4p"
        target.write_bytes(b"input")
        context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=self.resources,
        )
        applied_output = None

        def fake_run(arguments, *, capture=False, environment=None):
            nonlocal applied_output
            applied_output = Path(arguments[5])
            applied_output.write_bytes(target.read_bytes())
            return type("Result", (), {"stdout": ""})()

        with patch("liter8_workflow.run", side_effect=fake_run):
            context.apply(
                "devicetree", "normal", target,
                record_name="devicetree", capture_records=False,
            )

        self.assertIsNotNone(applied_output)
        assert applied_output is not None
        self.assertTrue(applied_output.name.startswith(".DeviceTree.im4p.liter8-"))
        self.assertFalse(applied_output.name.startswith(".."))

    def test_apply_patches_and_records_in_one_liter8_process(self):
        target = self.work / "kernelcache"
        target.write_bytes(b"clean")
        context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=self.resources,
        )
        commands = []

        def fake_run(arguments, *, capture=False, environment=None):
            commands.append(arguments)
            self.assertEqual(arguments[1:4], ["apply", "kernel", "restore"])
            self.assertEqual(arguments[4], target)
            self.assertEqual(arguments[6], "--records-out")
            Path(arguments[5]).write_bytes(b"patched")
            Path(arguments[7]).write_text("[]\n")
            return type("Result", (), {"stdout": ""})()

        with patch("liter8_workflow.run", side_effect=fake_run):
            context.apply("kernel", "restore", target, record_name="kernel-restore")

        self.assertEqual(len(commands), 1, "one workflow patch must launch Liter8 once")
        self.assertEqual(target.read_bytes(), b"patched")
        self.assertEqual(
            (self.work / "patch-records/kernel-restore.json").read_text(),
            "[]\n",
        )

    def test_failed_apply_keeps_target_and_does_not_publish_records(self):
        target = self.work / "kernelcache"
        target.write_bytes(b"previous output")
        context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=self.resources,
        )

        with patch(
            "liter8_workflow.run",
            side_effect=WorkflowError("pre-image mismatch"),
        ):
            with self.assertRaisesRegex(WorkflowError, "pre-image mismatch"):
                context.apply("kernel", "restore", target, record_name="kernel-restore")

        self.assertEqual(target.read_bytes(), b"previous output")
        self.assertFalse((self.work / "patch-records/kernel-restore.json").exists())

    def _create_synthetic_rootfs(
        self,
        directory_name: str = "rootfs-mount",
        *,
        product_version: str = "27.0",
        build: str = "24A5390f",
        setup_methods: int = 58,
        launchd_bytes: bytes = b"reviewed launchd",
        daemon_count: int = 1,
    ) -> tuple[Path, dict[str, str]]:
        mount = self.root / directory_name
        version = mount / "System/Library/CoreServices/SystemVersion.plist"
        launchd = mount / "sbin/launchd"
        launchd_cache = mount / "System/Library/xpc/launchd.plist"
        setup = mount / "Applications/Setup.app/Setup"
        version.parent.mkdir(parents=True, exist_ok=True)
        launchd.parent.mkdir(parents=True, exist_ok=True)
        launchd_cache.parent.mkdir(parents=True, exist_ok=True)
        setup.parent.mkdir(parents=True, exist_ok=True)
        version.write_bytes(plistlib.dumps({
            "ProductVersion": product_version,
            "ProductBuildVersion": build,
        }))
        launchd.write_bytes(launchd_bytes)
        daemons = {f"com.example.daemon{i}": {} for i in range(daemon_count)}
        launchd_cache.write_bytes(plistlib.dumps({"LaunchDaemons": daemons}))
        setup.write_bytes(build_synthetic_setup_binary(setup_methods))
        environment = {
            "LITER8_LAUNCHD_SHA": rootfs_workflow.sha256_file(launchd),
            "LITER8_LAUNCHD_CACHE_SHA": rootfs_workflow.sha256_file(launchd_cache),
            "LITER8_LAUNCHD_CACHE_DAEMONS": str(daemon_count),
            "LITER8_SETUP_METHODS": str(setup_methods),
        }
        return mount, environment

    def _rootfs_context(
        self,
        *,
        product_version: str = "27.0",
        build: str = "24A5390f",
        resources: Path | None = None,
    ) -> Context:
        return Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={"OS": "OS.dmg.aea"},
            liter8=self.liter8,
            resources=SCRIPTS.parent if resources is None else resources,
            product_version=product_version,
            build=build,
        )

    def _write_provision_context(
        self,
        *,
        product_version: str = "27.0",
        build: str = "24A5390f",
    ) -> dict[str, str]:
        document = json.loads(self.context_file.read_text())
        document["productVersion"] = product_version
        document["build"] = build
        document["components"]["OS"] = "OS.dmg.aea"
        self.context_file.write_text(json.dumps(document))
        return {
            **self.environment,
            "LITER8_RESOURCE_DIR": str(SCRIPTS.parent),
            "LITER8_FW_ACTION": "provision",
        }

    def test_rootfs_validation_binds_build_and_launchd(self):
        """A mounted DMG is trusted only after build, launchd, and Setup checks agree."""
        mount, env = self._create_synthetic_rootfs(setup_methods=58)
        context = self._rootfs_context()

        with patch.dict(os.environ, env):
            details = rootfs_workflow.validate_rootfs(context, mount)

        self.assertEqual(details["build"], "24A5390f")
        self.assertEqual(details["launchdSHA256"], env["LITER8_LAUNCHD_SHA"])
        self.assertEqual(details["launchdCacheSHA256"], env["LITER8_LAUNCHD_CACHE_SHA"])
        self.assertEqual(details["launchdCacheDaemonCount"], "1")
        self.assertEqual(details["setupControllerMethodCount"], "58")

    def test_rootfs_validation_rejects_another_build(self):
        mount, env = self._create_synthetic_rootfs(
            directory_name="wrong-rootfs",
            build="another-build",
            daemon_count=0,
            setup_methods=58,
        )
        context = self._rootfs_context()

        with self.assertRaisesRegex(WorkflowError, "expected 27.0.*24A5390f"):
            rootfs_workflow.validate_rootfs(context, mount, environment=env)

    def test_rootfs_validation_enforces_exact_setup_method_count_across_builds(self):
        mount_58, env_58 = self._create_synthetic_rootfs("rootfs-58", setup_methods=58)
        mount_66, env_66 = self._create_synthetic_rootfs("rootfs-66", setup_methods=66)
        context = self._rootfs_context()

        details_58 = rootfs_workflow.validate_rootfs(context, mount_58, environment=env_58)
        self.assertEqual(details_58["setupControllerMethodCount"], "58")
        details_66 = rootfs_workflow.validate_rootfs(context, mount_66, environment=env_66)
        self.assertEqual(details_66["setupControllerMethodCount"], "66")

        with self.assertRaisesRegex(
            WorkflowError,
            "has 58 controllerNeedsToRun methods, expected 66",
        ):
            rootfs_workflow.validate_rootfs(
                context, mount_58, environment={**env_58, "LITER8_SETUP_METHODS": "66"}
            )
        with self.assertRaisesRegex(
            WorkflowError,
            "has 66 controllerNeedsToRun methods, expected 58",
        ):
            rootfs_workflow.validate_rootfs(
                context, mount_66, environment={**env_66, "LITER8_SETUP_METHODS": "58"}
            )

    def test_rootfs_validation_rejects_missing_and_invalid_setup_method_env(self):
        mount, env = self._create_synthetic_rootfs("rootfs-env", setup_methods=58)
        context = self._rootfs_context()

        missing_env = dict(env)
        del missing_env["LITER8_SETUP_METHODS"]
        for bad_env, pattern in (
            (missing_env, "no reviewed Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": ""}, "no reviewed Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": "abc"}, "invalid Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": "0"}, "invalid Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": "-1"}, "invalid Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": "058"}, "invalid Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": " 58"}, "invalid Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": "+58"}, "invalid Setup method count"),
            ({**env, "LITER8_SETUP_METHODS": "58\n"}, "invalid Setup method count"),
        ):
            with self.subTest(value=bad_env.get("LITER8_SETUP_METHODS")):
                with self.assertRaisesRegex(WorkflowError, pattern):
                    rootfs_workflow.validate_rootfs(context, mount, environment=bad_env)

    def test_rootfs_validation_rejects_bad_setup_binary_and_missing_patcher(self):
        context = self._rootfs_context()

        # Missing Setup binary
        mount, env = self._create_synthetic_rootfs("missing-setup", setup_methods=58)
        setup_path = mount / "Applications/Setup.app/Setup"
        setup_path.unlink()
        with self.assertRaisesRegex(WorkflowError, "missing Applications/Setup.app/Setup"):
            rootfs_workflow.validate_rootfs(context, mount, environment=env)

        # Symlinked Setup binary
        real_setup = self.root / "external-setup"
        real_setup.write_bytes(build_synthetic_setup_binary(58))
        setup_path.symlink_to(real_setup)
        with self.assertRaisesRegex(WorkflowError, "must not be a symbolic link"):
            rootfs_workflow.validate_rootfs(context, mount, environment=env)

        # Parent directory symlink escaping mountpoint
        mount_escape, env_escape = self._create_synthetic_rootfs("escape-setup", setup_methods=58)
        outside_app = self.root / "outside-apps"
        (outside_app / "Setup.app").mkdir(parents=True)
        (outside_app / "Setup.app/Setup").write_bytes(build_synthetic_setup_binary(58))
        shutil.rmtree(mount_escape / "Applications")
        (mount_escape / "Applications").symlink_to(outside_app)
        with self.assertRaisesRegex(WorkflowError, "escapes root filesystem"):
            rootfs_workflow.validate_rootfs(context, mount_escape, environment=env_escape)

        # Malformed / truncated / non-Mach-O Setup binary
        for label, payload in (
            ("empty", b""),
            ("truncated", b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"),
            ("non-macho", b"not-a-macho" + b"\x00" * 32),
        ):
            with self.subTest(payload=label):
                mount_bad, env_bad = self._create_synthetic_rootfs(f"bad-setup-{label}", setup_methods=58)
                (mount_bad / "Applications/Setup.app/Setup").write_bytes(payload)
                with self.assertRaisesRegex(WorkflowError, "malformed or unsupported metadata"):
                    rootfs_workflow.validate_rootfs(context, mount_bad, environment=env_bad)

        # Valid Mach-O with 0 controllerNeedsToRun methods
        mount_zero, env_zero = self._create_synthetic_rootfs("zero-setup", setup_methods=0)
        with self.assertRaisesRegex(
            WorkflowError, "has 0 controllerNeedsToRun methods, expected 58"
        ):
            rootfs_workflow.validate_rootfs(
                context, mount_zero, environment={**env_zero, "LITER8_SETUP_METHODS": "58"}
            )

        # Missing device/patch_setup.py under context.resources
        mount_ok, env_ok = self._create_synthetic_rootfs("no-patcher", setup_methods=58)
        empty_resources_context = self._rootfs_context(resources=self.resources)
        with self.assertRaisesRegex(WorkflowError, "patch_setup.py is missing"):
            rootfs_workflow.validate_rootfs(empty_resources_context, mount_ok, environment=env_ok)

    def test_rootfs_validation_rejects_bad_mountpoint_context_and_plist(self):
        mount, env = self._create_synthetic_rootfs("bad-meta", setup_methods=58)
        context = self._rootfs_context()

        with self.assertRaisesRegex(WorkflowError, "root filesystem directory does not exist"):
            rootfs_workflow.validate_rootfs(context, self.root / "does-not-exist", environment=env)

        with self.assertRaisesRegex(WorkflowError, "no reviewed product version or build"):
            rootfs_workflow.validate_rootfs(
                self._rootfs_context(product_version="", build="24A5390f"),
                mount,
                environment=env,
            )

        version_path = mount / "System/Library/CoreServices/SystemVersion.plist"
        for bad_plist in (b"<plist><broken", b"not-a-plist", plistlib.dumps(["not", "a", "dict"])):
            version_path.write_bytes(bad_plist)
            with self.assertRaisesRegex(WorkflowError, "SystemVersion.plist"):
                rootfs_workflow.validate_rootfs(context, mount, environment=env)

    def test_measure_guards_delegates_setup_count_to_rootfs(self):
        mount, _ = self._create_synthetic_rootfs("measure-setup", setup_methods=58)
        self.assertEqual(
            measure_guards.setup_controller_count(mount / "Applications/Setup.app/Setup"),
            58,
        )

    def test_rootfs_prepare_rolls_back_mount_and_omits_state_on_setup_mismatch(self):
        mount, env = self._create_synthetic_rootfs("rollback-mount", setup_methods=66)
        root = self.work / rootfs_workflow.ROOTFS_DIRECTORY
        root.mkdir()
        image = root / rootfs_workflow.IMAGE_NAME
        image.write_bytes(b"synthetic decrypted rootfs")
        context = self._rootfs_context()

        attach_states = [None, ({}, mount), ({}, mount)]
        commands: list[list[object]] = []

        def fake_run(arguments, *, capture=False, environment=None):
            commands.append(list(arguments))
            return type("Result", (), {"stdout": ""})()

        with (
            patch.dict(os.environ, {**env, "LITER8_SETUP_METHODS": "58"}),
            patch.object(rootfs_workflow, "executable", return_value="mock-hdiutil"),
            patch.object(rootfs_workflow, "mountpoint_for_image", side_effect=attach_states),
            patch.object(rootfs_workflow, "run", side_effect=fake_run),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(
                WorkflowError, "has 66 controllerNeedsToRun methods, expected 58"
            ):
                rootfs_workflow.prepare(context)

        self.assertEqual([cmd[1] for cmd in commands], ["imageinfo", "attach", "detach"])
        self.assertEqual(commands[2], ["mock-hdiutil", "detach", mount])
        self.assertFalse((root / rootfs_workflow.STATE_NAME).exists())

        # Matching Setup method count publishes schema 2 state with setupControllerMethodCount.
        attach_states_ok = [None, ({}, mount)]
        commands_ok: list[list[object]] = []

        def fake_run_ok(arguments, *, capture=False, environment=None):
            commands_ok.append(list(arguments))
            return type("Result", (), {"stdout": ""})()

        with (
            patch.dict(os.environ, {**env, "LITER8_SETUP_METHODS": "66"}),
            patch.object(rootfs_workflow, "executable", return_value="mock-hdiutil"),
            patch.object(rootfs_workflow, "mountpoint_for_image", side_effect=attach_states_ok),
            patch.object(rootfs_workflow, "run", side_effect=fake_run_ok),
            redirect_stdout(io.StringIO()),
        ):
            rootfs_workflow.prepare(context)

        self.assertEqual([cmd[1] for cmd in commands_ok], ["imageinfo", "attach"])
        published = json.loads((root / rootfs_workflow.STATE_NAME).read_text())
        self.assertEqual(published["schema"], rootfs_workflow.STATE_SCHEMA)
        self.assertEqual(published["schema"], 2)
        self.assertEqual(published["setupControllerMethodCount"], "66")

    def test_rootfs_recognizes_only_aea1_envelopes(self):
        encrypted = self.root / "encrypted.aea"
        plaintext = self.root / "plaintext.dmg"
        encrypted.write_bytes(b"AEA1payload")
        plaintext.write_bytes(b"koly payload")
        self.assertTrue(rootfs_workflow.is_aea_encrypted(encrypted))
        self.assertFalse(rootfs_workflow.is_aea_encrypted(plaintext))
        self.assertEqual(rootfs_workflow.readable_size(3 * 1024**3), "3.0 GiB")

    def test_rootfs_finds_the_automatic_mountpoint_by_image_identity(self):
        """The mount path may change, but it must belong to our cached image."""
        image = self.work / "rootfs/OS.dmg"
        image.parent.mkdir()
        image.touch()
        inventory = [{
            "image-path": str(image),
            "system-entities": [{
                "dev-entry": "/dev/disk42s1",
                "mount-point": "/Volumes/Liter8Fixture",
            }],
        }]
        with patch.object(rootfs_workflow, "mounted_images", return_value=inventory):
            mounted = rootfs_workflow.mountpoint_for_image("hdiutil", image)

        self.assertIsNotNone(mounted)
        self.assertEqual(mounted[1], Path("/Volumes/Liter8Fixture"))

    def test_provision_uses_profile_bound_recorded_rootfs_mountpoint(self):
        mountpoint = self.root / "mounted-rootfs"
        image = self.work / "rootfs/OS.dmg"
        image.parent.mkdir()
        image.touch()
        (image.parent / "rootfs.json").write_text(json.dumps({
            "schema": 2,
            "profileID": "fixture-profile",
            "productVersion": "27.0",
            "build": "24A5390f",
            "launchdSHA256": "reviewed-launchd",
            "launchdCacheSHA256": "reviewed-cache",
            "launchdCacheDaemonCount": "731",
            "setupControllerMethodCount": "58",
            "image": str(image),
            "mountpoint": str(mountpoint),
        }))
        context = self._rootfs_context()

        rootfs = prepared_rootfs(context, {
            "LITER8_LAUNCHD_SHA": "reviewed-launchd",
            "LITER8_LAUNCHD_CACHE_SHA": "reviewed-cache",
            "LITER8_LAUNCHD_CACHE_DAEMONS": "731",
            "LITER8_SETUP_METHODS": "58",
        })
        self.assertEqual(rootfs, mountpoint.resolve())

    def test_prepared_rootfs_rejects_stale_schema_wrong_setup_and_missing_guards(self):
        mountpoint = self.root / "mounted-rootfs"
        image = self.work / "rootfs/OS.dmg"
        image.parent.mkdir()
        image.touch()
        state_file = image.parent / "rootfs.json"
        base_state = {
            "schema": 2,
            "profileID": "fixture-profile",
            "productVersion": "27.0",
            "build": "24A5390f",
            "launchdSHA256": "reviewed-launchd",
            "launchdCacheSHA256": "reviewed-cache",
            "launchdCacheDaemonCount": "731",
            "setupControllerMethodCount": "58",
            "image": str(image),
            "mountpoint": str(mountpoint),
        }
        base_env = {
            "LITER8_LAUNCHD_SHA": "reviewed-launchd",
            "LITER8_LAUNCHD_CACHE_SHA": "reviewed-cache",
            "LITER8_LAUNCHD_CACHE_DAEMONS": "731",
            "LITER8_SETUP_METHODS": "58",
        }
        context = self._rootfs_context()

        # Stale schema: 1 must fail closed.
        state_file.write_text(json.dumps({**base_state, "schema": 1}))
        with self.assertRaisesRegex(WorkflowError, "schema is outdated or invalid"):
            prepared_rootfs(context, base_env)

        # Non-dict JSON state must fail closed.
        state_file.write_text(json.dumps(["not", "a", "dict"]))
        with self.assertRaisesRegex(WorkflowError, "state is invalid"):
            prepared_rootfs(context, base_env)

        # Missing/empty image field must fail closed.
        for bad_image in (None, "", 123):
            bad_state = dict(base_state)
            if bad_image is None:
                del bad_state["image"]
            else:
                bad_state["image"] = bad_image
            state_file.write_text(json.dumps(bad_state))
            with self.assertRaisesRegex(WorkflowError, "unexpected decrypted image"):
                prepared_rootfs(context, base_env)

        # Setup count mismatch must fail closed.
        state_file.write_text(json.dumps({**base_state, "setupControllerMethodCount": "66"}))
        with self.assertRaisesRegex(WorkflowError, "another firmware profile"):
            prepared_rootfs(context, base_env)

        # Missing reviewed env guards must fail closed even if state also lacks the key.
        state_file.write_text(json.dumps(base_state))
        for guard_key in (
            "LITER8_LAUNCHD_SHA",
            "LITER8_LAUNCHD_CACHE_SHA",
            "LITER8_LAUNCHD_CACHE_DAEMONS",
            "LITER8_SETUP_METHODS",
        ):
            with self.subTest(missing_guard=guard_key):
                missing_env = dict(base_env)
                del missing_env[guard_key]
                with self.assertRaises(WorkflowError):
                    prepared_rootfs(context, missing_env)
                with self.assertRaises(WorkflowError):
                    prepared_rootfs(context, {**base_env, guard_key: ""})

    def test_prepared_rootfs_validates_explicit_ipsw_root_without_rootfs_json(self):
        mount, env = self._create_synthetic_rootfs("explicit-rootfs", setup_methods=58)
        context = self._rootfs_context()

        # Succeeds without rootfs/rootfs.json when mount passes full validation.
        self.assertFalse((self.work / "rootfs/rootfs.json").exists())
        resolved = prepared_rootfs(context, {**env, "IPSW_ROOT": str(mount)})
        self.assertEqual(resolved, mount.resolve())

        # Empty or whitespace IPSW_ROOT fails even if a valid rootfs.json exists.
        image = self.work / "rootfs/OS.dmg"
        image.parent.mkdir(parents=True, exist_ok=True)
        image.touch()
        (image.parent / "rootfs.json").write_text(json.dumps({
            "schema": 2,
            "profileID": "fixture-profile",
            "productVersion": "27.0",
            "build": "24A5390f",
            "launchdSHA256": env["LITER8_LAUNCHD_SHA"],
            "launchdCacheSHA256": env["LITER8_LAUNCHD_CACHE_SHA"],
            "launchdCacheDaemonCount": env["LITER8_LAUNCHD_CACHE_DAEMONS"],
            "setupControllerMethodCount": env["LITER8_SETUP_METHODS"],
            "image": str(image),
            "mountpoint": str(mount),
        }))
        for blank in ("", "   "):
            with self.assertRaisesRegex(WorkflowError, "must not be empty"):
                prepared_rootfs(context, {**env, "IPSW_ROOT": blank})

        # Nonexistent directory fails.
        with self.assertRaisesRegex(WorkflowError, "does not exist"):
            prepared_rootfs(context, {**env, "IPSW_ROOT": str(self.root / "missing-dir")})

        # Wrong build fails.
        wrong_build, _ = self._create_synthetic_rootfs("explicit-wrong-build", build="other")
        with self.assertRaisesRegex(WorkflowError, "expected 27.0.*24A5390f"):
            prepared_rootfs(context, {**env, "IPSW_ROOT": str(wrong_build)})

        # Wrong launchd SHA fails.
        wrong_launchd, _ = self._create_synthetic_rootfs(
            "explicit-wrong-launchd", launchd_bytes=b"other launchd"
        )
        with self.assertRaisesRegex(WorkflowError, "launchd SHA-256"):
            prepared_rootfs(context, {**env, "IPSW_ROOT": str(wrong_launchd)})

        # Wrong launchd.plist SHA fails.
        wrong_cache_sha, _ = self._create_synthetic_rootfs("explicit-wrong-cache-sha")
        (wrong_cache_sha / "System/Library/xpc/launchd.plist").write_bytes(
            plistlib.dumps({"LaunchDaemons": {"different": {}}})
        )
        with self.assertRaisesRegex(WorkflowError, "launchd.plist SHA-256"):
            prepared_rootfs(context, {**env, "IPSW_ROOT": str(wrong_cache_sha)})

        # Wrong launchd.plist daemon count fails.
        wrong_daemons, _ = self._create_synthetic_rootfs("explicit-wrong-daemons", daemon_count=2)
        with self.assertRaisesRegex(WorkflowError, "has 2 daemons, expected 1"):
            prepared_rootfs(
                context,
                {
                    **env,
                    "LITER8_LAUNCHD_CACHE_SHA": rootfs_workflow.sha256_file(
                        wrong_daemons / "System/Library/xpc/launchd.plist"
                    ),
                    "IPSW_ROOT": str(wrong_daemons),
                },
            )

        # Wrong Setup method count fails.
        wrong_setup, _ = self._create_synthetic_rootfs("explicit-wrong-setup", setup_methods=66)
        with self.assertRaisesRegex(
            WorkflowError, "has 66 controllerNeedsToRun methods, expected 58"
        ):
            prepared_rootfs(context, {**env, "IPSW_ROOT": str(wrong_setup)})

    def test_provision_rejects_invalid_ipsw_root_and_stale_state_before_runtime_setup(self):
        base_env = self._write_provision_context()
        valid_mount, guard_env = self._create_synthetic_rootfs("prov-valid", setup_methods=58)
        wrong_build_mount, _ = self._create_synthetic_rootfs("prov-wrong-build", build="24A999")
        wrong_setup_mount, _ = self._create_synthetic_rootfs("prov-wrong-setup", setup_methods=66)

        cases = [
            ("empty-ipsw-root", {**guard_env, "IPSW_ROOT": ""}, "must not be empty"),
            ("missing-ipsw-root", {**guard_env, "IPSW_ROOT": str(self.root / "nope")}, "does not exist"),
            ("wrong-build-ipsw-root", {**guard_env, "IPSW_ROOT": str(wrong_build_mount)}, "expected 27.0"),
            ("wrong-setup-ipsw-root", {**guard_env, "IPSW_ROOT": str(wrong_setup_mount)}, "expected 58"),
            (
                "missing-launchd-env",
                {k: v for k, v in guard_env.items() if k != "LITER8_LAUNCHD_SHA"}
                | {"IPSW_ROOT": str(valid_mount)},
                "reviewed launchd identity",
            ),
            (
                "missing-cache-sha-env",
                {k: v for k, v in guard_env.items() if k != "LITER8_LAUNCHD_CACHE_SHA"}
                | {"IPSW_ROOT": str(valid_mount)},
                "launchd cache identity",
            ),
            (
                "missing-cache-daemons-env",
                {k: v for k, v in guard_env.items() if k != "LITER8_LAUNCHD_CACHE_DAEMONS"}
                | {"IPSW_ROOT": str(valid_mount)},
                "launchd daemon count",
            ),
            (
                "missing-setup-env",
                {k: v for k, v in guard_env.items() if k != "LITER8_SETUP_METHODS"}
                | {"IPSW_ROOT": str(valid_mount)},
                "Setup method count",
            ),
        ]

        previous = Path.cwd()
        try:
            os.chdir(self.work)
            for check_flag in ("0", "1"):
                for label, extra_env, pattern in cases:
                    with self.subTest(check_only=check_flag, case=label):
                        env = {**base_env, **extra_env, "LITER8_CHECK_ONLY": check_flag}
                        with (
                            patch.dict(os.environ, env, clear=True),
                            patch.object(device_provision, "prepare_runtime") as mock_runtime,
                            patch.object(device_provision, "execute") as mock_execute,
                        ):
                            with self.assertRaisesRegex(WorkflowError, pattern):
                                device_provision.provision()
                        mock_runtime.assert_not_called()
                        mock_execute.assert_not_called()

                # Stale schema: 1 rootfs.json (no IPSW_ROOT) also fails before prepare_runtime.
                image = self.work / "rootfs/OS.dmg"
                image.parent.mkdir(parents=True, exist_ok=True)
                image.touch()
                (image.parent / "rootfs.json").write_text(json.dumps({
                    "schema": 1,
                    "profileID": "fixture-profile",
                    "productVersion": "27.0",
                    "build": "24A5390f",
                    "launchdSHA256": guard_env["LITER8_LAUNCHD_SHA"],
                    "launchdCacheSHA256": guard_env["LITER8_LAUNCHD_CACHE_SHA"],
                    "launchdCacheDaemonCount": guard_env["LITER8_LAUNCHD_CACHE_DAEMONS"],
                    "image": str(image),
                    "mountpoint": str(valid_mount),
                }))
                with self.subTest(check_only=check_flag, case="stale-schema-1"):
                    env = {**base_env, **guard_env, "LITER8_CHECK_ONLY": check_flag}
                    with (
                        patch.dict(os.environ, env, clear=True),
                        patch.object(device_provision, "prepare_runtime") as mock_runtime,
                        patch.object(device_provision, "execute") as mock_execute,
                    ):
                        with self.assertRaisesRegex(WorkflowError, "schema is outdated"):
                            device_provision.provision()
                    mock_runtime.assert_not_called()
                    mock_execute.assert_not_called()
        finally:
            os.chdir(previous)

    def test_provision_accepts_valid_ipsw_root_in_normal_and_check_modes(self):
        base_env = self._write_provision_context()
        mount, guard_env = self._create_synthetic_rootfs("prov-ok", setup_methods=58)
        self.assertFalse((self.work / "rootfs/rootfs.json").exists())

        previous = Path.cwd()
        try:
            os.chdir(self.work)

            # Normal mode
            normal_env = {**base_env, **guard_env, "IPSW_ROOT": str(mount), "LITER8_CHECK_ONLY": "0"}
            with (
                patch.dict(os.environ, normal_env, clear=True),
                patch.object(device_provision, "execute") as mock_execute,
            ):
                device_provision.provision()
            self.assertEqual(
                [call.args[0].name for call in mock_execute.call_args_list],
                ["fetch_payloads.sh", "install_dropbear.sh", "sshrd_provision.sh"],
            )
            self.assertTrue(all(not call.kwargs["check_only"] for call in mock_execute.call_args_list))
            self.assertEqual(
                mock_execute.call_args_list[0].kwargs["environment"]["IPSW_ROOT"],
                str(mount.resolve()),
            )

            # Check-only mode
            check_env = {**base_env, **guard_env, "IPSW_ROOT": str(mount), "LITER8_CHECK_ONLY": "1"}
            with (
                patch.dict(os.environ, check_env, clear=True),
                patch.object(device_provision, "execute") as mock_execute,
            ):
                device_provision.provision()
            self.assertEqual(
                [call.args[0].name for call in mock_execute.call_args_list],
                ["install_dropbear.sh", "sshrd_provision.sh"],
            )
            self.assertTrue(all(call.kwargs["check_only"] for call in mock_execute.call_args_list))
            self.assertEqual(
                mock_execute.call_args_list[0].kwargs["environment"]["IPSW_ROOT"],
                str(mount.resolve()),
            )

            # Recorded schema-2 rootfs.json fails closed if mount is missing in normal mode.
            unmounted = self.root / "unmounted-rootfs"
            image = self.work / "rootfs/OS.dmg"
            image.parent.mkdir(parents=True, exist_ok=True)
            image.touch()
            (image.parent / "rootfs.json").write_text(json.dumps({
                "schema": 2,
                "profileID": "fixture-profile",
                "productVersion": "27.0",
                "build": "24A5390f",
                "launchdSHA256": guard_env["LITER8_LAUNCHD_SHA"],
                "launchdCacheSHA256": guard_env["LITER8_LAUNCHD_CACHE_SHA"],
                "launchdCacheDaemonCount": guard_env["LITER8_LAUNCHD_CACHE_DAEMONS"],
                "setupControllerMethodCount": guard_env["LITER8_SETUP_METHODS"],
                "image": str(image),
                "mountpoint": str(unmounted),
            }))
            unmounted_env = {**base_env, **guard_env, "LITER8_CHECK_ONLY": "0"}
            with (
                patch.dict(os.environ, unmounted_env, clear=True),
                patch.object(device_provision, "prepare_runtime") as mock_runtime,
                patch.object(device_provision, "execute") as mock_execute,
            ):
                with self.assertRaisesRegex(WorkflowError, "mounted root filesystem is missing"):
                    device_provision.provision()
            mock_runtime.assert_not_called()
            mock_execute.assert_not_called()

            # Non-provision actions (e.g. bootstrap) must still run without rootfs guards.
            bootstrap_env = {
                **self.environment,
                "LITER8_RESOURCE_DIR": str(SCRIPTS.parent),
                "LITER8_FW_ACTION": "bootstrap",
            }
            with (
                patch.dict(os.environ, bootstrap_env, clear=True),
                patch.object(device_provision, "execute") as mock_execute,
            ):
                device_provision.provision()
            self.assertEqual(
                [call.args[0].name for call in mock_execute.call_args_list],
                ["install_bootstrap.sh"],
            )
        finally:
            os.chdir(previous)

    def test_setup_parser_keeps_patch_scope_class_owned(self):
        """The broad methlist sweep must not silently replace the proven class walk."""
        beta = SCRIPTS.parent.parent / "offsets/userland/Setup.pristine"
        release = SCRIPTS.parent.parent / "offsets/24A435/Setup"
        if not beta.is_file() or not release.is_file():
            self.skipTest("local beta-4 and RC Setup research binaries are absent")

        beta_targets = discover_targets(beta.read_bytes())
        release_targets = discover_targets(release.read_bytes())
        self.assertEqual(len(beta_targets), 65)
        self.assertEqual(len(release_targets), 66)
        beta_classes = {target["class"] for target in beta_targets}
        release_classes = {target["class"] for target in release_targets}
        self.assertEqual(release_classes - beta_classes, {"BuddyServicesTermsFlow"})
        self.assertEqual(beta_classes - release_classes, set())

    def test_restore_owns_tss_proxy_lifecycle(self):
        """The restore command must not leave an external proxy running."""
        context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=SCRIPTS.parent,
        )

        pid = None
        with self.assertRaisesRegex(RuntimeError, "simulated restore failure"):
            with redirect_stdout(io.StringIO()):
                with managed_tss_proxy(context) as url:
                    with urllib.request.urlopen(f"{url}/health") as response:
                        self.assertEqual(response.read(), b"ok\n")
                    pid = int((self.work / "tss-proxy.pid").read_text())
                    os.kill(pid, 0)
                    raise RuntimeError("simulated restore failure")
        self.assertFalse((self.work / "tss-proxy.pid").exists())
        assert pid is not None
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_restore_log_paths_are_durable_and_stage_output_is_visible(self):
        context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=SCRIPTS.parent,
        )
        first = restore_log_path(context)
        first.touch()
        second = restore_log_path(context)

        self.assertEqual(first.parent, self.work / "logs")
        self.assertNotEqual(first, second)
        output = io.StringIO()
        with redirect_stdout(output):
            stage(4, "run idevicerestore")
        self.assertIn("RESTORE STAGE 4/5: run idevicerestore", output.getvalue())
        self.assertIn("+" * 72, output.getvalue())

    def test_tss_retry_fields_are_inserted_only_once(self):
        request = (
            b"<?xml version='1.0'?><plist><dict>"
            b"<key>@HostIpAddress</key><string>127.0.0.1</string>"
            b"</dict></plist>"
        )
        modified = inject_euicc(request)
        self.assertEqual(modified.count(b"eUICC,ChipID"), 1)
        self.assertEqual(inject_euicc(modified), modified)

    def test_apticket_is_extracted_from_tss_and_completed_restore_log(self):
        ticket = b"\x30\x06\x16\x04IM4M"
        response_plist = plistlib.dumps({"ApImg4Ticket": ticket})
        response = (
            b"STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING="
            + quote_from_bytes(response_plist).encode()
        )
        self.assertEqual(ticket_from_tss_response(response), ticket)

        log = self.work / "logs/restore-cfw-fixture.log"
        log.parent.mkdir()
        formatted = " ".join(f"{byte:02x}" for byte in ticket)
        log.write_text(
            "ECID: 1234\n"
            "IPSW Product Build: 24A5390f Major: 24\n"
            "Getting ApNonce in Recovery mode... " + "01 " * 31 + "01\n"
            f'{{\n  "APTicket": <{formatted}>\n}}\n'
            f'{{\n  "APTicket": <{formatted}>\n}}\n'
            "Status: Restore Finished\n"
        )
        self.assertEqual(tickets_from_debug_log(log.read_text()), [ticket])
        output = capture_from_debug_log(log, self.work, profile_id="fixture-profile")
        self.assertEqual(output.read_bytes(), ticket)
        metadata = json.loads((self.work / "apticket.json").read_text())
        self.assertEqual(metadata["ecid"], 1234)
        self.assertEqual(metadata["build"], "24A5390f")
        self.assertEqual(metadata["profileID"], "fixture-profile")
        self.assertEqual(metadata["apNonce"], "01" * 32)

    def test_apticket_rejects_truncated_or_non_im4m_der(self):
        with self.assertRaises(WorkflowError):
            validate_im4m(b"\x30\x06\x16\x04IM")
        with self.assertRaises(WorkflowError):
            validate_im4m(b"\x30\x06\x16\x04NOPE")

    def test_ticket_must_be_explicit(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(WorkflowError):
                ticket_from_environment()

    def test_boot_output_is_replaced_only_at_publish(self):
        destination = self.work / "Ramdisk"
        staging = self.work / "staging"
        (destination).mkdir()
        (destination / "old").write_text("old")
        staging.mkdir()
        (staging / "new").write_text("new")

        publish_directory(staging, destination)

        self.assertFalse((destination / "old").exists())
        self.assertEqual((destination / "new").read_text(), "new")

    def test_sshrd_rejects_unreviewed_payload_before_host_operations(self):
        payloads = self.resources / "payloads"
        payloads.mkdir()
        (payloads / "ssh.tar.gz").write_bytes(b"not the reviewed payload")
        (payloads / "sftp_server_ents.plist").write_text("<plist/>")
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                context = Context.load()
                with self.assertRaisesRegex(WorkflowError, "SHA-256"):
                    # The ramdisk is published as an unsigned IM4P: `fw boot-rd`
                    # signs it for the nonce the device presents.
                    build_sshrd(context, self.work / "rd.im4p")
        finally:
            os.chdir(previous)

    def test_bundled_sshrd_payload_is_the_reviewed_archive(self):
        """Keep the checked-in runtime payload tied to its reviewed provenance."""
        payload = SCRIPTS.parent / "payloads" / "ssh.tar.gz"
        self.assertTrue(payload.is_file())
        self.assertEqual(sha256_file(payload), REVIEWED_PAYLOAD_SHA256)

    @staticmethod
    def _tool_directory(parent: Path, name: str, body: bytes) -> Path:
        """Create one PATH directory holding a single executable."""
        parent.mkdir()
        tool = parent / name
        tool.write_bytes(body)
        tool.chmod(0o755)
        return tool

    # A fat header advertising zero architecture slices. Every host rejects it
    # with the same "Bad CPU type in executable" that the x86_64 tools/gtar
    # produces on an Apple Silicon host without Rosetta, so the test does not
    # depend on the architecture it runs on.
    UNRUNNABLE = b"\xca\xfe\xba\xbe\x00\x00\x00\x00"

    def test_runnable_tool_skips_a_binary_this_host_cannot_execute(self):
        """tools/ comes first on PATH, so the first name match can be unrunnable."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundled = self._tool_directory(root / "tools", "gtar", self.UNRUNNABLE)
            installed = self._tool_directory(
                root / "homebrew", "gtar", b"#!/bin/sh\nexit 0\n"
            )
            path = os.pathsep.join([str(bundled.parent), str(installed.parent)])

            with patch.dict(os.environ, {"PATH": path}, clear=False):
                self.assertEqual(runnable_tool("gtar"), str(installed))
                # shutil.which is what picked the unrunnable copy before.
                self.assertEqual(shutil.which("gtar", path=path), str(bundled))

    def test_runnable_tool_accepts_a_nonzero_exit_and_honors_name_order(self):
        """Only the spawn is judged, and an operator's own ldid outranks the bundled one.

        ldid answers --version and exits 0, but 7zz exits 7 and other tools
        fail without real arguments, so a nonzero status must not disqualify a
        binary that clearly ran.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundled = self._tool_directory(
                root / "tools", "ldid_macosx_arm64", b"#!/bin/sh\nexit 0\n"
            )
            installed = self._tool_directory(
                root / "homebrew", "ldid", b"#!/bin/sh\nexit 1\n"
            )
            # Bundled directory first, exactly as the workflow orders PATH.
            path = os.pathsep.join([str(bundled.parent), str(installed.parent)])

            with patch.dict(os.environ, {"PATH": path}, clear=False):
                self.assertEqual(
                    runnable_tool("ldid", "ldid_macosx_arm64"), str(installed)
                )

    def test_runnable_tool_falls_back_to_the_homebrew_prefixes(self):
        """An inherited PATH may carry neither prefix, and Preflight searches both.

        Without this the two resolvers disagree: `liter8 preflight` reports the
        Homebrew gtar as runnable while the helper finds only the unrunnable
        bundled copy and fails before any image work.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundled = self._tool_directory(root / "tools", "gtar", self.UNRUNNABLE)
            installed = self._tool_directory(
                root / "homebrew", "gtar", b"#!/bin/sh\nexit 0\n"
            )

            with (
                patch.dict(os.environ, {"PATH": str(bundled.parent)}, clear=False),
                patch.object(
                    liter8_workflow,
                    "HOMEBREW_BINARY_DIRECTORIES",
                    (str(installed.parent),),
                ),
            ):
                self.assertEqual(runnable_tool("gtar"), str(installed))

    def test_runnable_tool_reports_nothing_when_no_candidate_executes(self):
        """A host with no usable copy must fail before any image work starts.

        Both search regions hold an unrunnable copy, so this also proves the
        Homebrew fallback is rejected on its own merits rather than skipped.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            on_path = self._tool_directory(root / "tools", "gtar", self.UNRUNNABLE)
            fallback = self._tool_directory(
                root / "homebrew", "gtar", self.UNRUNNABLE
            )

            with (
                patch.dict(os.environ, {"PATH": str(on_path.parent)}, clear=False),
                patch.object(
                    liter8_workflow,
                    "HOMEBREW_BINARY_DIRECTORIES",
                    (str(fallback.parent),),
                ),
            ):
                self.assertIsNone(runnable_tool("gtar"))

    def test_sshrd_privileged_operation_allows_interactive_sudo(self):
        """The workflow must let sudo display its normal password or Touch ID prompt."""
        with (
            patch.object(sshrd.os, "geteuid", return_value=501),
            patch.object(sshrd, "run") as runner,
        ):
            sshrd.privileged(["/usr/bin/hdiutil", "resize", "fixture.dmg"])

        # sudo's env_reset drops the hdiutil setting, so env restores it.
        runner.assert_called_once_with([
            "/usr/bin/sudo",
            "/usr/bin/env",
            "com_apple_hdiutil_nodeprecatedwarning=1",
            "/usr/bin/hdiutil",
            "resize",
            "fixture.dmg",
        ])

    def test_sshrd_does_not_nest_sudo_when_already_root(self):
        """A root caller should execute the host operation directly."""
        with (
            patch.object(sshrd.os, "geteuid", return_value=0),
            patch.object(sshrd, "run") as runner,
        ):
            sshrd.privileged(["/usr/bin/hdiutil", "resize", "fixture.dmg"])

        runner.assert_called_once_with([
            "/usr/bin/hdiutil",
            "resize",
            "fixture.dmg",
        ])

    def test_device_runtime_materializes_reviewed_inputs_and_keeps_outputs(self):
        """Provisioning gets mutable state without editing installed resources."""
        context = Context(
            profile_id="iphone12,1-n104ap-24A5390f",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=SCRIPTS.parent,
        )

        runtime = prepare_runtime(context)
        self.assertEqual(
            sha256_file(runtime / "bootstrap_1900.tar.zst"),
            BOOTSTRAP_SHA256,
        )
        self.assertEqual(sha256_file(runtime / "ssh.tar.gz"), SSHRD_PAYLOAD_SHA256)
        self.assertTrue((runtime.parent / "tools/sshpass").is_symlink())

        # Generated payloads are intentionally resumable across CLI runs.
        # exist_ok because prepare_runtime copies the whole of device/, so this
        # directory is already there on any checkout where payloads were built.
        generated = runtime / "payload/operator-note"
        generated.parent.mkdir(exist_ok=True)
        generated.write_text("keep me")
        self.assertEqual(prepare_runtime(context), runtime)
        self.assertEqual(generated.read_text(), "keep me")

    def test_command_runner_passes_curated_environment(self):
        result = run(
            ["/usr/bin/env"],
            capture=True,
            environment={"LITER8_TEST_ENVIRONMENT": "present"},
        )
        self.assertIn("LITER8_TEST_ENVIRONMENT=present", result.stdout.splitlines())

    def test_normal_boot_dropbear_does_not_install_shared_private_keys(self):
        installer = (SCRIPTS.parent / "device/install_dropbear.sh").read_text()
        cache_patcher = (SCRIPTS.parent / "device/patch_launchd_cache.py").read_text()
        self.assertNotIn("|/mnt1/private/etc/dropbear/dropbear_", installer)
        self.assertIn('"bin/sh|/mnt1/bin/sh"', installer)
        self.assertIn('"bin/ls|/mnt1/bin/ls"', installer)
        self.assertIn('"bin/cat|/mnt1/bin/cat"', installer)
        self.assertIn("mount -u -o rw /dev/disk1s1", installer)
        self.assertIn("mount -u -o rw /dev/disk1s2", installer)
        self.assertIn(".liter8-write-test", installer)
        self.assertNotIn('"-R"', cache_patcher)
        self.assertIn('"/private/var/dropbear/dropbear_rsa_host_key"', cache_patcher)
        self.assertIn('"/private/var/dropbear/dropbear_ecdsa_host_key"', cache_patcher)
        self.assertIn('"/private/var/dropbear/dropbear_dss_host_key"', cache_patcher)
        self.assertIn("/mnt2/dropbear", installer)
        self.assertIn("dropbearkey -t '$type' -s '$bits' -f '$key_file'", installer)
        self.assertIn("report_key", installer)
        self.assertIn("$CHMOD 600", installer)
        self.assertIn("closes during key exchange", (DEVICE / "finalize.sh").read_text())

    def test_normal_boot_dropbear_installs_the_sftp_subsystem_binary(self):
        """Dropbear execs a compiled-in SFTPSERVER_PATH; the System volume must hold it.

        The path is not configurable at runtime, and OpenSSH 9 and later use SFTP
        for scp with no fallback, so omitting this binary breaks both sftp and scp
        against a normally-booted device.
        """
        installer = (DEVICE / "install_dropbear.sh").read_text()
        optional = installer.split("OPTIONAL_FILES=(", 1)[1].split(")", 1)[0]
        self.assertIn('"usr/libexec/sftp-server|/mnt1/usr/libexec/sftp-server"', optional)
        self.assertIn("/mnt1/usr/libexec/sftp-server", installer.split("$CHMOD 755", 1)[1])
        self.assertIn("/mnt1/usr/libexec", installer.split("/bin/mkdir -p", 1)[1])
        # The archive member the installer names has to exist, or every provisioning
        # run fails in the preflight loop instead of at install time.
        payload = SCRIPTS.parent / "payloads" / "ssh.tar.gz"
        with tarfile.open(payload) as archive:
            member = archive.getmember("usr/libexec/sftp-server")
        self.assertTrue(member.isfile())

    def test_optional_dropbear_payload_cannot_fail_the_run_or_the_check(self):
        """sftp-server is a convenience and must not gate anything boot-critical.

        A sixth fatal transfer would let one flaky copy abort before the chmod and
        host-key steps, and counting it in the check would fail `fw provision
        --check` on every device provisioned before the file existed, stopping
        sshrd_provision.sh --check from running at all.
        """
        installer = (DEVICE / "install_dropbear.sh").read_text()
        critical = installer.split("FILES=(", 1)[1].split(")", 1)[0]
        self.assertNotIn("sftp-server", critical)
        # The recovery-critical set still ends with the files a login shell and
        # com.jbboot need, so nothing optional is transferred ahead of them.
        for entry in ('"bin/sh|/mnt1/bin/sh"', '"bin/ls|/mnt1/bin/ls"',
                      '"bin/cat|/mnt1/bin/cat"'):
            self.assertIn(entry, critical)
        # Every loop over the optional set has to be non-fatal: no `exit 1`, and the
        # report status discarded rather than folded into check_failed or fail.
        standalone = installer.split('for e in "${OPTIONAL_FILES[@]}"')[1:]
        self.assertEqual(len(standalone), 3, "install, --check and verify loops")
        for block in standalone:
            loop = block.split("done", 1)[0]
            self.assertNotIn("exit 1", loop)
            self.assertNotIn("check_failed=1", loop)
            self.assertNotIn("fail=1", loop)
        # The digest-pinned archive is a local resource, so a missing member there
        # stays fail-closed in the staging preflight.
        preflight = installer.split('for e in "${FILES[@]}" "${OPTIONAL_FILES[@]}"', 1)
        self.assertEqual(len(preflight), 2)
        self.assertIn("not in the tarball", preflight[1].split("done", 1)[0])

    def test_setup_shell_owns_its_usb_forward_and_reports_transport_failure(self):
        """A refused SSH connection must not be mislabeled as missing zsh."""
        setup = (SCRIPTS.parent / "device/setup_shell.sh").read_text()
        self.assertIn("iproxy 2222 22", setup)
        self.assertIn("cannot reach normal-boot SSH on port 2222", setup)
        self.assertIn("normal-boot SSH disconnected", setup)
        self.assertIn("exit 1", setup)

    def test_finalize_is_guarded_and_uses_the_proven_bootstrap_invocation(self):
        finalizer = (DEVICE / "finalize.sh").read_text()
        runner = (SCRIPTS / "device_provision.py").read_text()
        self.assertIn('NO_PASSWORD_PROMPT=1 /var/jb/bin/sh /var/jb/prep_bootstrap.sh', finalizer)
        self.assertIn("prep_bootstrap.sh.liter8-backup", finalizer)
        self.assertIn(".liter8-system-apps-registered", finalizer)
        self.assertIn("dropbear_ecdsa_host_key", finalizer)
        self.assertIn("container app already exists", finalizer)
        self.assertIn("/var/jb/usr/bin/uicache -a", finalizer)
        self.assertIn('action == "finalize"', runner)

    def test_finalize_assistive_touch_transport_fails_closed_and_is_atomic(self):
        """A transport fault must not replace the live Accessibility preferences."""
        finalizer = (DEVICE / "finalize.sh").read_text()
        assistive = finalizer.split('say "AssistiveTouch"', 1)[1].split(
            'say "SpringBoard restart"', 1
        )[0]
        self.assertNotIn(" scp ", assistive)

        helpers = []
        for name in (
            "assistive_probe_remote_plist",
            "assistive_push_plist_atomically",
        ):
            match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", finalizer, re.M | re.S)
            self.assertIsNotNone(match, f"{name}() is no longer defined in finalize.sh")
            helpers.append(match.group(0))
        helper_source = "\n".join(helpers)

        probe_driver = helper_source + r'''
die() { print -r -- "$1" >&2; return 1; }
SSHPASS=$1
PW=alpine
SSHOPT=()
DEV=root@localhost
sh_dev() {
    "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "$@"
}
if assistive_probe_remote_plist /remote/accessibility.plist; then
    print -r -- "$assistive_present"
else
    exit $?
fi
'''
        with tempfile.TemporaryDirectory(prefix="liter8-assistive-ssh-") as directory:
            fake_bin = Path(directory)
            fake_ssh = fake_bin / "ssh"
            fake_ssh.write_text(
                "#!/bin/sh\n"
                "[ \"${PROBE_RESULT:-}\" != error ] || exit 1\n"
                "printf %s \"${PROBE_RESULT:-}\"\n"
            )
            fake_ssh.chmod(0o755)
            environment = {
                **os.environ,
                "PATH": f"{fake_bin}:/usr/bin:/bin",
            }
            wrapper = DEVICE / "askpass-sshpass"
            for response, expected in (("file", "yes"), ("absent", "no")):
                result = subprocess.run(
                    ["/bin/zsh", "-c", probe_driver, "probe-test", str(wrapper)],
                    capture_output=True,
                    text=True,
                    env={**environment, "PROBE_RESULT": response},
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
            for response, message in (
                ("error", "could not inspect"),
                ("symlink", "refusing symlink"),
                ("other", "refusing non-regular file"),
                ("maybe", "unexpected response"),
            ):
                result = subprocess.run(
                    ["/bin/zsh", "-c", probe_driver, "probe-test", str(wrapper)],
                    capture_output=True,
                    text=True,
                    env={**environment, "PROBE_RESULT": response},
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

        with tempfile.TemporaryDirectory(prefix="liter8-assistive-") as directory:
            root = Path(directory)
            local = root / "accessibility.plist"
            local.write_bytes(b"plist payload")
            log = root / "ssh.log"
            remote_root = root / "remote-root"
            remote_root.mkdir()
            preferences = root / "preferences"
            preferences.mkdir()
            remote = preferences / "accessibility.plist"
            victim = root / "victim"
            victim.write_bytes(b"victim sentinel")
            planted = preferences / "accessibility.plist.liter8.planted"
            planted.symlink_to(victim)

            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_chown = fake_bin / "chown"
            fake_chown.write_text("#!/bin/sh\nexit 0\n")
            fake_chown.chmod(0o755)

            push_driver = helper_source + r'''
die() { print -r -- "$1" >&2; return 1; }
RPATH=:
ASSISTIVE_STAGING_DIR=$REMOTE_STAGING
sh_dev() {
    print -r -- "$*" >> "$CALL_LOG"
    if [[ "$PUSH_MODE" == upload-error && "$*" == *"cat >"* ]]; then
        cat >/dev/null
        return 1
    fi
    if [[ "$PUSH_MODE" == install-error && "$*" == *"chown mobile:mobile"* ]]; then
        cat >/dev/null
        return 1
    fi
    /bin/sh -c "$*"
}
assistive_push_plist_atomically "$LOCAL_PLIST" "$REMOTE_PLIST"
'''
            for mode, expected_status in (("ok", 0), ("upload-error", 1), ("install-error", 1)):
                log.write_text("")
                remote.write_bytes(b"live original")
                result = subprocess.run(
                    ["/bin/zsh", "-c", push_driver],
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "PATH": f"{fake_bin}:/usr/bin:/bin",
                        "CALL_LOG": str(log),
                        "LOCAL_PLIST": str(local),
                        "PUSH_MODE": mode,
                        "REMOTE_PLIST": str(remote),
                        "REMOTE_STAGING": str(remote_root),
                    },
                    check=False,
                )
                self.assertEqual(result.returncode, expected_status, result.stderr)
                calls = log.read_text()
                self.assertIn(
                    f"mktemp {remote_root}/.liter8-accessibility.XXXXXX",
                    calls,
                )
                # Dropbear's PATH has no /usr/sbin, so the remote calls
                # must carry RPATH or chown fails whenever l8boot's /tmp
                # links are absent. The driver's RPATH is ":", so the
                # expanded prefix shows up as ":; " in the log.
                self.assertNotIn(f"cat > {remote}\n", calls)
                self.assertEqual(victim.read_bytes(), b"victim sentinel")
                self.assertTrue(planted.is_symlink())
                self.assertEqual(list(remote_root.iterdir()), [])
                if mode == "ok":
                    self.assertEqual(remote.read_bytes(), b"plist payload")
                    self.assertIn(f"cat > {remote_root}/.liter8-accessibility.", calls)
                    self.assertIn(":; chown mobile:mobile", calls)
                    self.assertIn(f"mv -f {remote_root}/.liter8-accessibility.", calls)
                else:
                    self.assertEqual(remote.read_bytes(), b"live original")
                    self.assertIn(f"rm -f {remote_root}/.liter8-accessibility.", calls)
                    # The failure-path cleanup carries the same RPATH prefix.
                    self.assertIn(":; rm -f", calls)

    def test_finalize_surfaces_assistive_touch_before_incomplete_exit(self):
        """An unhealthy boot job must not leave d79ap without navigation."""
        finalizer = (DEVICE / "finalize.sh").read_text()
        restart = re.search(
            r"^restart_springboard\(\) \{\n.*?^\}\n",
            finalizer,
            re.M | re.S,
        )
        self.assertIsNotNone(restart)
        marker = "if (( ${FINALIZE_INCOMPLETE:-0} )); then\n"
        self.assertIn(marker, finalizer)
        incomplete_tail = marker + finalizer.rsplit(marker, 1)[1]
        driver = restart.group(0) + r'''
say() { :; }
ok() { :; }
die() { print -r -- "$1" >&2; exit 1; }
sh_dev() { print -r -- "$*" >> "$CALL_LOG"; }
RPATH=:
FINALIZE_INCOMPLETE=1
ASSISTIVE_TOUCH_NEEDS_RESTART=1
''' + incomplete_tail

        with tempfile.TemporaryDirectory(prefix="liter8-assistive-incomplete-") as directory:
            log = Path(directory) / "ssh.log"
            result = subprocess.run(
                ["/bin/zsh", "-c", driver],
                capture_output=True,
                text=True,
                env={**os.environ, "CALL_LOG": str(log)},
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("automatic boot job is unhealthy", result.stderr)
            calls = log.read_text().splitlines()
            self.assertEqual(len(calls), 1)
            self.assertIn("killall -9 SpringBoard", calls[0])

    def test_screentime_override_preserves_unrelated_launchd_state(self):
        path = self.root / "disabled.plist"
        with path.open("wb") as stream:
            plistlib.dump({"com.example.existing": False}, stream, fmt=plistlib.FMT_BINARY)

        with redirect_stdout(io.StringIO()):
            screen_time(path, verify_only=False)
            screen_time(path, verify_only=True)

        with path.open("rb") as stream:
            document = plistlib.load(stream)
        self.assertIs(document["com.example.existing"], False)
        for label in SCREEN_TIME_LABELS:
            self.assertIs(document[label], True)
        self.assertEqual(path.read_bytes()[:8], b"bplist00")

    def test_screentime_override_with_sep_enables_familycircled(self):
        path = self.root / "disabled.plist"
        with path.open("wb") as stream:
            plistlib.dump(
                {
                    "com.example.existing": False,
                    "com.apple.familycircled": True,
                },
                stream,
                fmt=plistlib.FMT_BINARY,
            )

        with self.assertRaises(SystemExit):
            screen_time(path, verify_only=True, with_sep=True)

        with redirect_stdout(io.StringIO()):
            screen_time(path, verify_only=False, with_sep=True)
            screen_time(path, verify_only=True, with_sep=True)

        with path.open("rb") as stream:
            document = plistlib.load(stream)
        self.assertIs(document["com.example.existing"], False)
        self.assertIs(document["com.apple.familycircled"], False)
        for label in SCREEN_TIME_LABELS:
            if label != "com.apple.familycircled":
                self.assertIs(document[label], True)
        self.assertEqual(path.read_bytes()[:8], b"bplist00")

        # SEP-less verification rejects a --with-sep override plist.
        with self.assertRaises(SystemExit):
            screen_time(path, verify_only=True, with_sep=False)

        # CLI --with-sep rejects absent com.apple.familycircled when verifying.
        absent_path = self.root / "disabled-absent.plist"
        with absent_path.open("wb") as stream:
            plistlib.dump(
                {label: True for label in SCREEN_TIME_LABELS if label != "com.apple.familycircled"},
                stream,
                fmt=plistlib.FMT_BINARY,
            )
        res = subprocess.run(
            [
                sys.executable,
                str(DEVICE / "userland_fixups.py"),
                "screen-time",
                str(absent_path),
                "--verify",
                "--with-sep",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("com.apple.familycircled", res.stderr)

    def test_userland_provisioning_is_wired_into_device_verification(self):
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        self.assertLessEqual(
            {"ticket", "setup", "userland", "pairing", "screentime", "injection"},
            default_step_set(provisioner, r'^STEPS="([^"]*)"'),
        )
        self.assertIn("mount -u -o rw /dev/disk1s2", provisioner)
        self.assertIn("Data volume NOT writable", provisioner)
        self.assertIn("verify_userland_patch coreauthd", provisioner)
        self.assertIn("verify_userland_patch lockdownd", provisioner)
        self.assertIn("verify_userland_patch remotepairingdeviced", provisioner)
        self.assertIn("deploy_pairing_library", provisioner)
        self.assertIn("deploy_remotepairing_library", provisioner)
        self.assertIn("deploy_coreauth_library", provisioner)
        self.assertIn("deploy_userland_daemon coreauthd", provisioner)
        self.assertIn("if ! wants userland", provisioner)
        self.assertIn(".liter8-pairing-fallback", provisioner)
        self.assertIn('verify_system_dylib "l8pair dylib"', provisioner)
        self.assertIn('verify_system_dylib "l8remotepairing dylib"', provisioner)
        self.assertIn('verify_system_dylib "l8coreauth dylib"', provisioner)
        self.assertIn('note "ScreenTime overrides"', provisioner)
        self.assertIn('note "Setup CodeDirectory/id"', provisioner)
        self.assertIn('note "System /bin/sh"', provisioner)
        self.assertIn('""|*ABSENT*|*MISSING*', provisioner)
        self.assertIn("verify.Setup.orig", provisioner)
        self.assertIn('-I"$setup_identifier"', provisioner)
        self.assertIn("SSH_ATTEMPTS=5", provisioner)
        self.assertIn("liter8-ssh-out.XXXXXX", provisioner)
        self.assertIn("liter8-ssh-put.XXXXXX", provisioner)

    def test_provisioning_help_needs_no_device_environment_or_host_tools(self):
        environment = os.environ.copy()
        for name in (
            "LITER8_LAUNCHD_SHA",
            "LITER8_LAUNCHD_CACHE_SHA",
            "LITER8_LAUNCHD_CACHE_DAEMONS",
            "LITER8_SETUP_METHODS",
        ):
            environment.pop(name, None)
        environment["PATH"] = "/usr/bin:/bin"

        result = subprocess.run(
            [DEVICE / "sshrd_provision.sh", "--list"],
            capture_output=True,
            text=True,
            env=environment,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("steps: mounts ticket setup userland pairing", result.stdout)
        self.assertIn("coreauthd companion guard", result.stdout)

    def test_pairing_fallback_is_narrow_and_marker_gated(self):
        source = (DEVICE / "pairingfix/l8pair.c").read_text()
        auth_source = (DEVICE / "pairingfix/l8pair_auth.m").read_text()
        builder = (DEVICE / "pairingfix/build.sh").read_text()
        payload_builder = (DEVICE / "fetch_payloads.sh").read_text()
        fixups = (DEVICE / "userland_fixups.py").read_text()
        remotexpc_source = (DEVICE / "remotexpcfix/l8remotepairing.c").read_text()
        remotexpc_builder = (DEVICE / "remotexpcfix/build.sh").read_text()

        self.assertIn("lockdown-identities", source)
        self.assertIn("com.apple.lockdown.pairingkeypair", source)
        self.assertIn("kSecUseSystemKeychain", source)
        self.assertIn("fallback_enabled()", source)
        self.assertIn("O_NOFOLLOW", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemCopyMatching", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemAdd", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemDelete", source)
        self.assertIn("kLocationBasedTrustComputerPolicy = 1028", auth_source)
        self.assertIn('strcmp(program, "lockdownd")', auth_source)
        self.assertIn("pairing_fallback_enabled()", auth_source)
        self.assertIn("error.code != -1000", auth_source)
        self.assertIn('@"LocationBasedTrustComputer"', auth_source)
        self.assertIn('@"failed: -3"', auth_source)
        self.assertIn("gOriginalEvaluatePolicy(", auth_source)
        self.assertIn("method_setImplementation", auth_source)

        # Exact 24A446 lockdownd evidence: Copy/Delete carry kSecClassKey, but
        # SecItemAdd relies on the SecKeyRef in kSecValueRef and omits class.
        identity_matcher = source.split(
            "static bool is_pairing_identity_dictionary", 1
        )[1].split("static CFDataRef read_key_data", 1)[0]
        add_hook = source.split("static OSStatus l8_SecItemAdd", 1)[1].split(
            "static OSStatus l8_SecItemDelete", 1
        )[0]
        copy_hook = source.split(
            "static OSStatus l8_SecItemCopyMatching", 1
        )[1].split("static OSStatus l8_SecItemAdd", 1)[0]
        self.assertNotIn("kSecClass", identity_matcher)
        self.assertIn("kSecValueRef", add_hook)
        self.assertIn("item_class != NULL", add_hook)
        self.assertIn("kSecClassKey", copy_hook)

        self.assertIn("-install_name /usr/lib/l8pair.dylib", builder)
        self.assertIn('"$BASE/l8pair_auth.m"', builder)
        self.assertLessEqual(
            {"sileo", "helpers", "cache", "injection", "pairing"},
            default_step_set(payload_builder, r'^WANT="\$\{\*:-([^}]*)\}"'),
        )
        self.assertIn('"lockdownd": ("/usr/lib/l8pair.dylib"', fixups)

        self.assertIn('strcmp(program, "remotepairingdeviced")', remotexpc_source)
        self.assertIn("fallback_marker_status()", remotexpc_source)
        self.assertIn("options != NULL", remotexpc_source)
        self.assertIn("state != 0", remotexpc_source)
        self.assertIn("formatted = MKBDeviceFormattedForContentProtection()", remotexpc_source)
        self.assertIn("unlocked = MKBDeviceUnlockedSinceBoot()", remotexpc_source)
        self.assertIn("formatted != 0", remotexpc_source)
        self.assertIn("unlocked != 1", remotexpc_source)
        self.assertIn("return 3", remotexpc_source)
        self.assertIn("/usr/lib/.liter8-remotepairing-fallback", remotexpc_source)
        self.assertIn("guard state=%d", remotexpc_source)
        self.assertIn("com.apple.RemotePairing", remotexpc_source)
        self.assertIn("Remote Pairing Identity", remotexpc_source)
        self.assertIn("Remote Pairing Paired Peer", remotexpc_source)
        self.assertIn("Liter8RemotePairingKeychainItems", remotexpc_source)
        self.assertIn("CFPreferencesAppSynchronize", remotexpc_source)
        self.assertIn(
            "DYLD_INTERPOSE(l8_MKBGetDeviceLockState, MKBGetDeviceLockState)",
            remotexpc_source,
        )
        self.assertIn(
            "DYLD_INTERPOSE(l8_SecItemCopyMatching, SecItemCopyMatching)",
            remotexpc_source,
        )
        self.assertIn(
            "DYLD_INTERPOSE(l8_SecItemAdd, SecItemAdd)",
            remotexpc_source,
        )
        self.assertIn(
            "DYLD_INTERPOSE(l8_SecItemUpdate, SecItemUpdate)",
            remotexpc_source,
        )
        self.assertIn(
            "DYLD_INTERPOSE(l8_SecItemDelete, SecItemDelete)",
            remotexpc_source,
        )
        self.assertNotIn("LAContext", remotexpc_source)
        self.assertIn(
            "-install_name /usr/lib/l8remotepairing.dylib",
            remotexpc_builder,
        )
        self.assertIn("-framework Security", remotexpc_builder)
        self.assertIn("exactly five interposers", remotexpc_builder)
        self.assertIn("remotexpcfix/l8remotepairing.dylib", payload_builder)
        self.assertIn('"/usr/lib/l8remotepairing.dylib"', fixups)
        self.assertIn(
            '"remotepairingdeviced.load-l8remotepairing"',
            fixups,
        )

        coreauth_source = (DEVICE / "coreauthfix/l8coreauth.m").read_text()
        self.assertIn("LACDTORatchetSEPStateParser", coreauth_source)
        self.assertIn("ratchetStateFromState:", coreauth_source)
        self.assertIn("kRatchetStateBytes = 0x14b", coreauth_source)
        self.assertIn("length >= kRatchetStateBytes", coreauth_source)
        self.assertIn("method_setImplementation", coreauth_source)
        self.assertIn('"coreauthd": ("/usr/lib/l8coreauth.dylib"', fixups)

    def test_every_must_dev_command_prints_its_marker(self):
        """must_dev succeeds only when the device output contains DONE_OK.

        A command that never echoes the marker fails even when it worked,
        which is how the trustd backup stopped every fresh provision.
        """
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        calls = []
        for match in re.finditer(r"(?<![A-Za-z0-9_])must_dev\s+", provisioner):
            line_start = provisioner.rfind("\n", 0, match.start()) + 1
            if provisioner[line_start : match.start()].lstrip().startswith("#"):
                continue
            index = match.end()
            word = []
            quote = None
            while index < len(provisioner):
                char = provisioner[index]
                if quote:
                    if char == "\\" and quote == '"':
                        word.append(provisioner[index : index + 2])
                        index += 2
                        continue
                    if char == quote:
                        quote = None
                    word.append(char)
                    index += 1
                elif char in "\"'":
                    quote = char
                    word.append(char)
                    index += 1
                elif char.isspace():
                    break
                else:
                    word.append(char)
                    index += 1
            calls.append("".join(word))
        self.assertTrue(calls, "no must_dev calls found")
        for command in calls:
            self.assertIn("DONE_OK", command, f"must_dev command never prints DONE_OK: {command}")

    def test_trustd_backup_transaction_passes_on_success_and_fails_closed(self):
        """Run the real trustd backup must_dev calls against a scratch file.

        sh_dev is stubbed to run locally. A fresh device (no trustd.orig)
        must stage and publish the backup; a missing source binary must still
        abort before anything is published.
        """
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        must_dev = re.search(r"^must_dev\(\) {\n.*?^}\n", provisioner, re.M | re.S)
        die = re.search(r"^die\(\) .*\n", provisioner, re.M)
        self.assertIsNotNone(must_dev, "must_dev() is no longer defined in sshrd_provision.sh")
        self.assertIsNotNone(die, "die() is no longer defined in sshrd_provision.sh")
        stage = re.search(
            r"must_dev \"cp '\$T_DEVICE' '\$T_DEVICE\.orig\.part'[^\n]*\\\n[^\n]*\n", provisioner
        )
        publish = re.search(
            r"must_dev \"mv '\$T_DEVICE\.orig\.part' '\$T_DEVICE\.orig'[^\n]*\\\n[^\n]*\n", provisioner
        )
        self.assertIsNotNone(stage, "trustd backup staging call not found")
        self.assertIsNotNone(publish, "trustd backup publish call not found")
        helpers = 'sh_dev() { sh -c "$1"; }\n' + die.group(0) + must_dev.group(0)

        def transaction(device_file):
            script = (
                helpers
                + f"T_DEVICE='{device_file}'\n"
                + stage.group(0)
                + publish.group(0)
                + "echo TRANSACTION_OK\n"
            )
            return subprocess.run(["sh", "-c", script], capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as tmp:
            trustd = Path(tmp) / "trustd"
            trustd.write_bytes(b"stock trustd")
            result = transaction(trustd)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TRANSACTION_OK", result.stdout)
            self.assertEqual((Path(tmp) / "trustd.orig").read_bytes(), b"stock trustd")
            self.assertFalse((Path(tmp) / "trustd.orig.part").exists())

            missing = Path(tmp) / "absent"
            result = transaction(missing)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("could not stage the trustd backup", result.stdout)
            self.assertNotIn("TRANSACTION_OK", result.stdout)
            self.assertFalse((Path(tmp) / "absent.orig").exists())

    def test_keychain_master_is_owned_by_the_securityd_account(self):
        """A root-owned master is unreadable to securityd, which runs as _securityd.

        Runs the provisioner's own securityd_uid and keychain_master_state
        against a scratch tree, with sh_dev stubbed to run there locally, so
        the verdicts are the ones the device check would print.
        """
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        self.assertNotIn("chown 0:0 '$K_MASTER", provisioner)
        self.assertIn('keychain_master_state "$SECD_UID"', provisioner)
        # Stock ownership is _securityd:wheel; a directory provisioning has to
        # create gets the measured 24B156 stock 0755 instead of a root owner.
        # The ramdisk has no chown on PATH, so a bare `chown` would silently do
        # nothing: every owner change names /usr/sbin/chown and must abort on
        # failure.
        self.assertIn("RAMDISK_CHOWN=/usr/sbin/chown", provisioner)
        self.assertIn("$RAMDISK_CHOWN $K_UID:0 '$K_MASTER' || exit 1", provisioner)
        self.assertIn("$RAMDISK_CHOWN $K_UID:0 /mnt2/Keychains || exit 1", provisioner)
        self.assertIn("$RAMDISK_CHOWN 0:0 '$K_MARKER' || exit 1", provisioner)
        self.assertIn("chmod 0755 /mnt2/Keychains", provisioner)
        self.assertNotIn("mkdir -p /mnt2/Keychains", provisioner)
        self.assertNotRegex(provisioner, r"(?m)^\s*chown ", "a bare chown silently fails on the ramdisk")
        bodies = []
        for name in ("securityd_uid", "keychain_master_state"):
            match = re.search(rf"^{name}\(\) {{\n.*?^}}\n", provisioner, re.M | re.S)
            self.assertIsNotNone(match, f"{name}() is no longer defined in sshrd_provision.sh")
            assert match is not None
            bodies.append(match.group(0))
        helpers = "\n".join(bodies)
        uid = os.getuid()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mnt1/private/etc").mkdir(parents=True)
            (root / "mnt1/private/etc/passwd").write_text(
                "root:*:0:0:System Administrator:/var/root:/bin/sh\n"
                f"_securityd:*:{uid}:{uid}:securityd:/var/empty:/usr/bin/false\n"
            )
            (root / "mnt2/Keychains").mkdir(parents=True)
            master = root / "mnt2/Keychains/l8keychain.master"
            stub = (
                'sh_dev() { sh -c "$(printf %s "$1" | '
                f'sed -e "s#/mnt1#{root}/mnt1#g" -e "s#/mnt2#{root}/mnt2#g")"; }}\n'
            )

            def state(expected_uid):
                """Return '<parsed securityd uid>|<master verdict for expected_uid>'."""
                script = (stub + helpers +
                          f'printf "%s|%s" "$(securityd_uid)" "$(keychain_master_state {expected_uid})"\n')
                return subprocess.run(["sh", "-c", script], capture_output=True,
                                      text=True, check=True).stdout

            self.assertEqual(state(uid), f"{uid}|MISSING")
            master.write_bytes(b"k" * 32)
            master.chmod(0o600)
            self.assertEqual(state(uid), f"{uid}|OK")
            # Owned by an account other than securityd's: the 24B156 failure.
            self.assertIn("MISMATCH (owner uid", state(uid + 1))
            master.chmod(0o640)
            self.assertIn("MISMATCH (mode", state(uid))
            master.chmod(0o600)
            master.write_bytes(b"k" * 31)
            self.assertIn("MISMATCH (size 31", state(uid))
            # A symlink is not a missing master: the shim refuses it with
            # O_NOFOLLOW, so it has to be reported as the fault it is.
            real = root / "mnt2/Keychains/real.master"
            real.write_bytes(b"k" * 32)
            real.chmod(0o600)
            master.unlink()
            master.symlink_to(real)
            self.assertIn("MISMATCH (symlink", state(uid))

    def test_airport_credential_shim_is_narrow_and_marker_gated(self):
        source = (DEVICE / "wififix/l8wifi.c").read_text()
        builder = (DEVICE / "wififix/build.sh").read_text()
        payload_builder = (DEVICE / "fetch_payloads.sh").read_text()
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        fixups = (DEVICE / "userland_fixups.py").read_text()

        # The shim claims exactly the AirPort generic-password item and
        # leaves every other keychain request to the real implementation.
        self.assertIn('CFSTR("AirPort")', source)
        self.assertIn("kSecClassGenericPassword", source)
        self.assertIn("kSecUseSystemKeychain", source)
        self.assertIn("is_airport_password_query", source)
        self.assertIn("fallback_enabled()", source)
        self.assertIn('strcmp(program, L8WIFI_TARGET_PROGRAM)', source)
        self.assertIn("O_NOFOLLOW", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemCopyMatching", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemAdd", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemUpdate", source)
        self.assertIn("DYLD_INTERPOSE(l8_SecItemDelete", source)

        # The marker is what turns the shim on, and it must be the operator's
        # to create: root-owned and not group or other writable.
        self.assertIn("L8WIFI_MARKER_UID 0", source)
        self.assertIn("S_ISREG(status.st_mode)", source)
        self.assertIn("(status.st_mode & (S_IWGRP | S_IWOTH)) == 0", source)

        # The store holds the password, so it must be private.
        self.assertIn("S_IRUSR | S_IWUSR", source)
        self.assertIn("kMaximumStoreBytes", source)

        # The dylib belongs on the sealed System volume: a restricted platform
        # binary declines to load a dylib from anywhere else.
        self.assertIn("-install_name /usr/lib/l8wifi.dylib", builder)
        self.assertIn("-framework Security", builder)
        self.assertIn("-not_for_dyld_shared_cache", builder)
        self.assertIn('"wifid": ("/usr/lib/l8wifi.dylib"', fixups)
        self.assertIn('"wifid.load-l8wifi"', fixups)

        # The payload set builds and ships it, and the provisioning step
        # deploys the dylib, patches wifid and enables the marker.
        self.assertIn("wififix/l8wifi.dylib", payload_builder)
        self.assertIn('"/usr/lib/l8wifi.dylib"', fixups)
        self.assertIn("deploy_wifi_library", provisioner)
        self.assertIn("deploy_userland_daemon wifid", provisioner)
        self.assertIn("enable_wifi_credentials", provisioner)
        self.assertIn("verify_userland_patch wifid /mnt1/usr/sbin/wifid", provisioner)
        self.assertIn('verify_system_dylib "l8wifi dylib"', provisioner)
        self.assertIn("AirPort credential marker", provisioner)
        self.assertIn("/mnt1/usr/lib/.liter8-wifi-credentials", provisioner)
        self.assertIn("/mnt1/usr/lib/l8wifi.dylib", provisioner)
        self.assertLessEqual(
            {"sileo", "helpers", "cache", "injection", "pairing", "wifi"},
            default_step_set(payload_builder, r'^WANT="\$\{\*:-([^}]*)\}"'),
        )
        self.assertLessEqual(
            {"ticket", "setup", "userland", "pairing", "wifi"},
            default_step_set(provisioner, r'^STEPS="([^"]*)"'),
        )

    def test_oslog_reader_is_pinned_installed_and_verified(self):
        """The log reader is a fixed resource and reaches the device intact."""
        payload = SCRIPTS.parent / "payloads/oslog"
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        logdev = (SCRIPTS.parent / "tools/logdev").read_text()

        # The binary is a pinned resource, not something a build produces.
        self.assertTrue(payload.is_file())
        self.assertEqual(sha256_file(payload), OSLOG_SHA256)
        self.assertTrue(os.access(payload, os.X_OK))

        # It reaches the device as a symlink into the immutable resources, so
        # the mutable work directory can never supply a different binary.
        context = Context(
            profile_id="iphone12,1-n104ap-24A5390f",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={},
            liter8=self.liter8,
            resources=SCRIPTS.parent,
        )
        runtime = prepare_runtime(context)
        staged = runtime / "oslog"
        self.assertTrue(staged.is_symlink())
        self.assertEqual(staged.resolve(), payload.resolve())
        self.assertEqual(sha256_file(staged), OSLOG_SHA256)

        # A resource whose bytes are not the pinned ones must fail closed,
        # rather than installing a reader that was never validated.
        with tempfile.TemporaryDirectory(prefix="liter8-oslog-") as directory:
            resources = Path(directory)
            (resources / "device").mkdir()
            (resources / "device/bootstrap_1900.tar.zst").write_bytes(b"")
            (resources / "tools").mkdir()
            (resources / "payloads").mkdir()
            (resources / "payloads/ssh.tar.gz").symlink_to(
                SCRIPTS.parent / "payloads/ssh.tar.gz"
            )
            (resources / "payloads/oslog").write_bytes(b"not the reader")
            broken = Context(
                profile_id="iphone12,1-n104ap-24A5390f",
                work=self.work,
                source=self.source,
                cfw=self.work / "CFW",
                components={},
                liter8=self.liter8,
                resources=resources,
            )
            with self.assertRaises(WorkflowError):
                prepare_runtime(broken)

        # The device copy lands in root's home on the Data volume, which is
        # the only writable place on a booted device, and it is compared byte
        # for byte after the transfer.
        self.assertIn("/mnt2/root/oslog", provisioner)
        self.assertIn("oslog readback hash mismatch", provisioner)
        self.assertIn("com.apple.private.logging.stream", provisioner)
        self.assertLessEqual(
            {"logging"},
            default_step_set(provisioner, r'^STEPS="([^"]*)"'),
        )

        # The reader is a convenience and nothing else on the device depends
        # on it, so its absence must not make the verification say "do not
        # boot". It is reported, and the reporting helper cannot fail.
        self.assertIn('report "oslog reader"', provisioner)
        self.assertNotIn('note "oslog reader"', provisioner)
        report = re.search(r"^report\(\) \{\n(.*?)^\}", provisioner, re.M | re.S)
        self.assertIsNotNone(report, "the report helper is missing")
        assert report is not None
        self.assertNotIn("FAIL=1", report.group(1))

        # The host helper defaults to the Data-volume path the reader is
        # installed at, and keeps the legacy path among its fallback probes.
        default = re.search(r'^DEFAULT_DEVICE_OSLOG = "([^"]+)"', logdev, re.M)
        self.assertIsNotNone(default, "the default oslog path is missing")
        assert default is not None
        self.assertEqual(default.group(1), "/private/var/root/oslog")
        fallbacks = re.search(r'^FALLBACK_CANDIDATES = \((.*?)^\)', logdev, re.M | re.S)
        self.assertIsNotNone(fallbacks, "the fallback oslog candidates are missing")
        assert fallbacks is not None
        self.assertEqual(
            re.findall(r'"([^"]+)"', fallbacks.group(1)),
            ["/private/var/root/oslog", "/var/root/oslog"],
        )

    def test_oslog_reader_resolves_in_the_checkout_and_the_staged_runtime(self):
        """The reader is found wherever the provisioning script is run from.

        The staged runtime carries it beside the scripts, and the checkout
        has it one level up. A run from the checkout that cannot find it
        would stop half way through the device work.
        """
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        payload = SCRIPTS.parent / "payloads/oslog"
        resolution = re.search(
            r'^OSLOG="\$BASE/oslog"\n\[ -f "\$OSLOG" \] \|\| OSLOG="\$BASE/\.\./payloads/oslog"$',
            provisioner,
            re.M,
        )
        self.assertIsNotNone(resolution, "the reader resolution is missing")
        assert resolution is not None

        def resolved(base: Path) -> Path:
            result = subprocess.run(
                ["sh", "-c", f'BASE="{base}"; {resolution.group(0)}; printf %s "$OSLOG"'],
                capture_output=True,
                text=True,
                check=True,
            )
            return Path(result.stdout).resolve()

        # From the checkout: the committed copy one level up.
        self.assertEqual(resolved(DEVICE), payload.resolve())
        # From the staged runtime: the symlink beside the scripts.
        with tempfile.TemporaryDirectory(prefix="liter8-oslog-") as directory:
            staged = Path(directory)
            (staged / "oslog").symlink_to(payload)
            self.assertEqual(resolved(staged), payload.resolve())

    def test_userland_builder_preserves_identity_and_entitlements(self):
        liter8 = SCRIPTS.parent / ".build/debug/liter8"
        ldid = SCRIPTS.parent / "tools/ldid_macosx_arm64"
        fixtures = SCRIPTS.parent.parent / "offsets/userland"
        if not liter8.is_file() or not ldid.is_file() or not fixtures.is_dir():
            self.skipTest("local beta-4 userland fixture or debug tools are absent")

        expected_records = {"coreauthd": 2, "mobileactivationd": 5, "ctkd": 2}
        for name, count in expected_records.items():
            fixture = fixtures / name
            if not fixture.is_file():
                self.skipTest(f"local beta-4 fixture is absent: {name}")
            output = self.root / f"{name}.patched"
            records = self.root / f"{name}.records.json"
            with redirect_stdout(io.StringIO()):
                build_binary(
                    liter8=liter8,
                    ldid=ldid,
                    plan=name,
                    pristine=fixture,
                    output=output,
                    records=records,
                )

            self.assertEqual(signing_identifier(output), signing_identifier(fixture))
            self.assertEqual(entitlements(ldid, output), entitlements(ldid, fixture))
            self.assertEqual(len(json.loads(records.read_text())), count)

        coreauth_records = json.loads((self.root / "coreauthd.records.json").read_text())
        self.assertEqual(coreauth_records[-1]["id"], "coreauthd.load-l8coreauth")
        self.assertEqual(coreauth_records[-1]["path"], "/usr/lib/l8coreauth.dylib")

    def test_boot_manifest_rejects_wrong_mode_and_modified_artifacts(self):
        fixture_context = self.make_boot_set("restore")

        self.assertEqual(validate_boot_set(fixture_context, "restore"), self.work / "Ramdisk")
        with self.assertRaisesRegex(WorkflowError, "expected normal"):
            validate_boot_set(fixture_context, "normal")

        (self.work / "Ramdisk/iBEC.im4p").write_bytes(b"tampered")
        with self.assertRaisesRegex(WorkflowError, "changed after generation"):
            validate_boot_set(fixture_context, "restore")

    def test_normal_boot_manifest_records_the_public_kernel_plan(self):
        fixture_context = self.make_boot_set("normal", kernel_plan="boot-public")
        manifest = json.loads((self.work / "Ramdisk/liter8-boot.json").read_text())
        self.assertEqual(manifest["kernelPlan"], "boot-public")
        self.assertEqual(validate_boot_set(fixture_context, "normal"), self.work / "Ramdisk")

    def test_normal_boot_manifest_records_the_txm_plan(self):
        # boot-permissive relaxes code signing for every process, so a boot set
        # has to say which TXM it carries, and the extra key must not break
        # fw boot.
        fixture_context = self.make_boot_set(
            "normal", kernel_plan="boot-jit", txm_plan="boot-permissive"
        )
        manifest = json.loads((self.work / "Ramdisk/liter8-boot.json").read_text())
        self.assertEqual(manifest["txmPlan"], "boot-permissive")
        self.assertEqual(validate_boot_set(fixture_context, "normal"), self.work / "Ramdisk")

    def test_normal_boot_is_built_for_function_hooks(self):
        # No switch: every normal boot carries both code-signing relaxations.
        self.assertEqual(normal_boot_plans(patch_txm=True), ("boot-jit", "boot-permissive"))

    def test_no_txm_plan_without_txm_in_the_identity(self):
        # j171aap has no SPTM/TXM: only the kernel half applies there.
        self.assertEqual(normal_boot_plans(patch_txm=False), ("boot-jit", None))

    def test_normal_boot_plans_with_explicit_tfp0(self):
        self.assertEqual(
            normal_boot_plans(patch_txm=True, tfp0=True),
            ("boot-tfp0", "boot-permissive"),
        )

    def test_normal_boot_plans_with_explicit_sep(self):
        self.assertEqual(
            normal_boot_plans(patch_txm=True, with_sep=True),
            ("boot-sep", "boot-permissive"),
        )
        self.assertEqual(
            normal_boot_plans(patch_txm=False, with_sep=True),
            ("boot-sep", None),
        )
        self.assertEqual(
            normal_boot_plans(patch_txm=True, tfp0=True, with_sep=True),
            ("boot-sep-tfp0", "boot-permissive"),
        )
        self.assertEqual(
            normal_boot_plans(patch_txm=False, tfp0=True, with_sep=True),
            ("boot-sep-tfp0", None),
        )

    def test_devicetree_plan_selection(self):
        self.assertEqual(devicetree_plan("normal"), "normal")
        self.assertEqual(devicetree_plan("normal", with_sep=True), "normal-sep")
        self.assertEqual(devicetree_plan("restore"), "restore")
        with self.assertRaisesRegex(WorkflowError, "restore boot does not support --with-sep"):
            devicetree_plan("restore", with_sep=True)

    def test_boot_sequence_uses_only_firmware_in_the_identity(self):
        # The j171aap 23H30 erase identity has no SPTM/TXM, PMP or WCH, and its
        # profile says so. The absence alone is not enough any more.
        components = {
            name: f"Firmware/{name}.im4p" for name in (
                "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                "RestoreTrustCache", "SIO", "SEP",
            )
        }
        fixture_context = self.make_boot_set(
            "restore", components=components, optional_firmware=J171AAP_OPTIONAL)
        self.assertEqual(
            [name for name, _, _ in selected_firmware_sequence(
                components, "restore", optional_firmware=J171AAP_OPTIONAL)],
            ["RestoreLogo.img4", "ANE.img4", "AOP.img4", "AVE.img4",
             "GFX.img4", "ISP.img4", "RestoreTrustCache.img4", "SIO.img4"],
        )
        self.assertEqual(validate_boot_set(fixture_context, "restore"), self.work / "Ramdisk")
        self.assertFalse(has_txm(components, "restore"))

    def test_rejects_an_identity_missing_firmware_common_to_every_board(self):
        """A dropped common image must fail here, not reach the device.

        Only SPTM, PMP and WCH may be absent, and only because j171aap has no
        SPTM. Selecting by what the identity happens to contain would omit a
        common image silently, and validate_boot_set derives its required
        filenames from the same result, so nothing downstream would catch it.
        """
        # SPTM and TXM travel together or has_txm rejects the pair first.
        n104 = {name: name for name, _, _ in PASSTHROUGH_IMG4}
        n104["Ap,RestoreTrustedExecutionMonitor"] = "txm.im4p"
        j171aap = {
            name: f"Firmware/{name}.im4p" for name in (
                "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                "RestoreTrustCache", "SIO", "SEP",
            )
        }
        for board, components, optional in (
            ("n104", n104, frozenset()),
            ("j171aap", j171aap, J171AAP_OPTIONAL),
        ):
            for dropped in ("ANE", "AOP", "AVE", "GFX", "ISP", "SIO", "SEP", "RestoreLogo"):
                partial = {k: v for k, v in components.items() if k != dropped}
                with self.subTest(board=board, dropped=dropped):
                    with self.assertRaisesRegex(
                        WorkflowError, f"missing required boot firmware: {dropped}"
                    ):
                        selected_firmware_sequence(
                            partial, "restore", optional_firmware=optional
                        )

    def test_optional_firmware_is_optional_only_where_the_profile_says_so(self):
        """The same absence must pass for j171aap and fail for n104ap.

        Deciding by presence alone is what let an n104 identity missing PMP or
        WCH ship an incomplete chain: those images were mandatory in the n104
        workflow and only j171aap has the documented exception.
        """
        components = {name: name for name, _, _ in PASSTHROUGH_IMG4}
        components["Ap,RestoreTrustedExecutionMonitor"] = "txm.im4p"
        # Dropping SPTM drops TXM with it; has_txm owns that pairing and has its
        # own test.
        for dropped in (
            ("Ap,SecurePageTableMonitor", "Ap,RestoreTrustedExecutionMonitor"),
            ("PMP",),
            ("WCHFirmwareUpdater",),
        ):
            partial = {k: v for k, v in components.items() if k not in dropped}
            with self.subTest(board="j171aap", dropped=dropped[0]):
                selected = [name for name, _, _ in selected_firmware_sequence(
                    partial, "restore", optional_firmware=J171AAP_OPTIONAL)]
                self.assertNotIn(f"{dropped[0]}.img4", selected)
                self.assertIn("ANE.img4", selected)
            with self.subTest(board="n104ap", dropped=dropped[0]):
                # n104ap declares nothing optional, which is every profile today.
                with self.assertRaisesRegex(
                    WorkflowError, f"missing required boot firmware: .*{re.escape(dropped[0])}"
                ):
                    selected_firmware_sequence(partial, "restore")

    def test_d331_optional_list_is_exactly_sptm_and_pmp(self):
        """22H390 d331 ships no SPTM and no PMP, but it does ship WirelessPower.

        The two d331 profiles declare exactly the two absent images. The empty
        list is what every older profile carries and is refused here, and WCH
        must stay out of the list: naming it makes selected_passthrough omit
        WCH.img4 from a chain that needs it, which is the silent incompleteness
        the list exists to prevent.
        """
        d331 = {
            name: f"Firmware/{name}.im4p" for name in (
                "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                "RestoreTrustCache", "SIO", "WCHFirmwareUpdater", "SEP",
            )
        }
        d331_optional = frozenset({"Ap,SecurePageTableMonitor", "PMP"})
        for mode in ("normal", "restore"):
            selected = [name for name, _, _ in selected_firmware_sequence(
                d331, mode, optional_firmware=d331_optional)]
            self.assertIn("WCH.img4", selected)
            self.assertIn("RestoreTrustCache.img4", selected)
            self.assertNotIn("SPTM.img4", selected)
            self.assertNotIn("PMP.img4", selected)
            self.assertFalse(has_txm(d331, mode))
        with self.assertRaisesRegex(
            WorkflowError,
            "missing required boot firmware: Ap,SecurePageTableMonitor, PMP",
        ):
            selected_firmware_sequence(d331, "normal")
        widened = d331_optional | {"WCHFirmwareUpdater"}
        # Naming WCH optional is the hazard recorded in the integration report:
        # on an identity that lacks it the chain quietly omits WirelessPower.
        # This profile must never carry that name, and the real identity shows
        # why - with the reviewed list, its absence is refused.
        without_wch = {k: v for k, v in d331.items() if k != "WCHFirmwareUpdater"}
        self.assertNotIn(
            "WCH.img4",
            [name for name, _, _ in selected_firmware_sequence(
                without_wch, "normal", optional_firmware=widened)],
        )
        with self.assertRaisesRegex(
            WorkflowError, "missing required boot firmware: WCHFirmwareUpdater"
        ):
            selected_firmware_sequence(without_wch, "normal", optional_firmware=d331_optional)

    def test_rejects_an_optional_list_naming_firmware_that_is_not_passthrough(self):
        """A typo in a profile must fail loudly rather than widen nothing."""
        components = {name: name for name, _, _ in PASSTHROUGH_IMG4}
        components["Ap,RestoreTrustedExecutionMonitor"] = "txm.im4p"
        with self.assertRaisesRegex(WorkflowError, "not passthrough: PMPP"):
            selected_firmware_sequence(
                components, "restore", optional_firmware=frozenset({"PMPP"})
            )

    def test_rejects_an_identity_missing_the_selected_trust_cache(self):
        """Exactly one trust cache is sent, and it is the one the profile picks."""
        components = {
            name: name for name, _, _ in PASSTHROUGH_IMG4 if name != "StaticTrustCache"
        }
        components["Ap,TrustedExecutionMonitor"] = "txm.im4p"
        with self.assertRaisesRegex(WorkflowError, "missing required boot firmware: StaticTrustCache"):
            selected_firmware_sequence(components, "normal", static_trust_cache=True)
        # The other cache being absent is irrelevant when it is not selected.
        self.assertIn(
            "RestoreTrustCache.img4",
            [name for name, _, _ in selected_firmware_sequence(components, "normal")],
        )

    def test_static_trust_cache_is_profile_selected_for_normal_boot_only(self):
        components = {
            name: f"Firmware/{name}.im4p" for name in (
                "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                "StaticTrustCache", "RestoreTrustCache", "SIO", "SEP",
            )
        }

        def names(mode, static):
            return [name for name, _, _ in selected_firmware_sequence(
                components, mode, static_trust_cache=static,
                optional_firmware=J171AAP_OPTIONAL)]

        self.assertIn("StaticTrustCache.img4", names("normal", True))
        self.assertNotIn("RestoreTrustCache.img4", names("normal", True))
        for mode, static in (("normal", False), ("restore", True), ("restore", False)):
            self.assertIn("RestoreTrustCache.img4", names(mode, static))
            self.assertNotIn("StaticTrustCache.img4", names(mode, static))

    def test_rejects_partial_sptm_txm_boot_chain(self):
        components = {name: name for name, _, _ in PASSTHROUGH_IMG4}
        del components["Ap,SecurePageTableMonitor"]
        components["Ap,RestoreTrustedExecutionMonitor"] = "txm.im4p"
        # SPTM has to be legitimately optional here, or the missing-firmware
        # check rejects it before has_txm can see the broken pair. The pairing
        # rule is what this test is about.
        with self.assertRaisesRegex(WorkflowError, "incomplete restore SPTM/TXM pair"):
            selected_firmware_sequence(
                components, "restore", optional_firmware=J171AAP_OPTIONAL
            )

    def test_restore_boot_sequence_signs_at_boot_and_sets_boot_arguments(self):
        boot_arguments = "rd=md0 -v fixture"
        fixture_context = self.make_boot_set("restore", boot_arguments=boot_arguments)
        signer = FakeSigner()
        events: list[tuple] = []

        def fake_run(command, **_):
            events.append(("run", [str(part) for part in command]))

        def fake_direct(command, **_):
            events.append(("direct", [str(part) for part in command]))
            return type("Result", (), {"returncode": 0})()

        def fake_create(_context, im4p, _ticket, output, *, fourcc=None):
            events.append(("create", Path(im4p).name, Path(output).name, fourcc))
            Path(output).parent.mkdir(parents=True, exist_ok=True)
            Path(output).write_bytes(b"signed")

        signer.events = events
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=fake_run),
            patch("device_boot.create_img4", side_effect=fake_create),
            patch("device_boot.subprocess.run", side_effect=fake_direct),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot-rd", "LITER8_IRECOVERY": "/custom/irecovery"}),
        ):
            # Progress is useful interactively but should not obscure the test
            # runner's own result stream.
            with redirect_stdout(io.StringIO()):
                boot_device()

        reads = [position for position, event in enumerate(events) if event[0] == "nonce"]
        uploads = [position for position, event in enumerate(events)
                   if event[0] == "run" and event[1][:2] == ["/custom/irecovery", "-f"]]

        def upload_index(name):
            return next(
                position for position, event in enumerate(events)
                if event[0] == "run" and event[1][:2] == ["/custom/irecovery", "-f"]
                and event[1][2].endswith(name)
            )

        # The ticket is minted for the nonce read in iBSS recovery, because
        # iBEC itself needs a ticket and nothing can be read from iBEC recovery
        # until it runs. A read after `go` and another before bootx prove the
        # nonce did not move.
        self.assertEqual(len(reads), 3)
        self.assertLess(reads[0], upload_index("iBEC.img4"))
        # One enumeration feeds the mint (nonce + SEP nonce + ECID); the other
        # two are the single-value re-reads after iBEC and before bootx.
        self.assertEqual(
            len([event for event in events[:upload_index("iBEC.img4")] if event[0] == "nonce"]),
            1,
        )
        self.assertGreater(reads[1], upload_index("iBEC.img4"))
        self.assertLess(reads[1], upload_index("RestoreLogo.img4"))
        self.assertGreater(reads[2], upload_index("Kernelcache.img4"))
        self.assertGreater(upload_index("Kernelcache.img4"), upload_index("SEP.img4"))
        self.assertLess(upload_index("RestoreRamdisk.img4"), upload_index("DeviceTree.img4"))
        self.assertLess(upload_index("DeviceTree.img4"), upload_index("SEP.img4"))
        self.assertGreater(len(uploads), 10)

        # Every member is signed and its nonce asserted before the first upload.
        created = [event for event in events if event[0] == "create"]
        unsigned = {name: f"{name}.img4" for name in self.manifest_document()["unsigned"]}
        passthrough = {
            f"{name}" for name in (
                "RestoreLogo.img4", "ANE.img4", "AOP.img4", "AVE.img4", "SPTM.img4",
                "GFX.img4", "ISP.img4", "PMP.img4", "RestoreTrustCache.img4",
                "SIO.img4", "WCH.img4", "SEP.img4",
            )
        }
        self.assertEqual({event[2] for event in created}, set(unsigned.values()) | passthrough)
        assert_nonce = [
            position for position, event in enumerate(events)
            if event[0] == "direct" and "assert-nonce" in event[1]
        ]
        self.assertEqual(len(assert_nonce), len(created))
        self.assertLess(max(assert_nonce), upload_index("iBEC.img4"))
        self.assertTrue(all(
            events[position][1][-1] == signer.ap_nonce for position in assert_nonce
        ))
        # The loopback proxy lives only for that signing window, and a stable
        # nonce means one mint for the whole set.
        self.assertFalse(signer.euicc_retry)
        self.assertEqual(signer.ticket_requests, [
            (signer.ap_nonce, signer.sep_nonce, "http://127.0.0.1:1"),
        ])
        self.assertEqual([event for event in events if event[0] == "mint"],
                         [("mint", signer.ap_nonce)])

        # The literal comes from the context, and it is the last command before
        # bootx, as recovery.c:512-519 sends it.
        last_run = [event[1] for event in events if event[0] == "run"][-1]
        self.assertEqual(last_run, ["/custom/irecovery", "-c", f"setenv boot-args {boot_arguments}"])
        self.assertEqual(events[-1], ("direct", ["/custom/irecovery", "-c", "bootx"]))

    def test_restore_boot_sequence_source_has_no_boot_argument_literal(self):
        """The literal is patch semantics: it belongs to the iBSS resolver only."""
        source = (SCRIPTS / "device_boot.py").read_text()
        self.assertNotIn("rd=md0", source)
        self.assertNotIn("wdt=-1", source)
        self.assertNotIn("backlight-level", source)

    def test_restore_boot_refuses_a_manifest_without_fresh_signing(self):
        fixture_context = self.make_boot_set("restore")
        document = self.manifest_document()
        del document["signing"]
        self.write_manifest_document(document)
        with self.assertRaisesRegex(WorkflowError, "ticket minted at boot"):
            validate_boot_set(fixture_context, "restore")

    def test_restore_boot_refuses_another_boot_argument_literal(self):
        # A manifest from another build's literal must never boot this profile,
        # and the advice has to name the one fix that can reconcile them.
        fixture_context = self.make_boot_set("restore", boot_arguments="rd=md0 -v fixture")
        document = self.manifest_document()
        document["bootArguments"]["restore"] = "rd=md0 -v other"
        self.write_manifest_document(document)
        with self.assertRaisesRegex(
            WorkflowError,
            "run fw get-rd and fw boot-rd with the same --serial setting",
        ):
            validate_boot_set(fixture_context, "restore")

    def test_restore_boot_names_the_side_that_carries_serial(self):
        """get-rd --serial and boot-rd disagreeing must say which side has it."""
        base = "rd=md0 -v fixture"
        serial = f"{base} serial=3"
        # Manifest built with --serial, boot without it.
        fixture_context = self.make_boot_set("restore", boot_arguments=base)
        document = self.manifest_document()
        document["bootArguments"]["restore"] = serial
        self.write_manifest_document(document)
        with self.assertRaisesRegex(
            WorkflowError, "manifest was built with --serial and this boot was not"
        ):
            validate_boot_set(fixture_context, "restore")
        # Manifest built without it, boot with --serial.
        fixture_context = self.make_boot_set("restore", boot_arguments=serial)
        document = self.manifest_document()
        document["bootArguments"]["restore"] = base
        self.write_manifest_document(document)
        with self.assertRaisesRegex(
            WorkflowError, "manifest was built without --serial and this boot passes it"
        ):
            validate_boot_set(fixture_context, "restore")
        # Both --serial is consistent, so the set validates.
        fixture_context = self.make_boot_set("restore", boot_arguments=serial)
        self.assertEqual(validate_boot_set(fixture_context, "restore"), self.work / "Ramdisk")

    def test_restore_boot_does_not_blame_serial_for_an_unrelated_literal(self):
        """Only a trailing-token difference is a --serial mismatch; the serial text
        itself lives in Swift, so the check must not key on it."""
        fixture_context = self.make_boot_set("restore", boot_arguments="rd=md0 -v fixture")
        document = self.manifest_document()
        document["bootArguments"]["restore"] = "rd=md1 -v fixture serial=3"
        self.write_manifest_document(document)
        with self.assertRaisesRegex(WorkflowError, "another boot-argument literal; run fw get-rd"):
            validate_boot_set(fixture_context, "restore")
        # The derivation is purely structural: no copy of Swift's argument here.
        self.assertNotIn('"serial=3"', (SCRIPTS / "device_boot.py").read_text())

    def test_restore_boot_refuses_a_manifest_literal_that_is_not_a_string(self):
        fixture_context = self.make_boot_set("restore")
        document = self.manifest_document()
        document["bootArguments"]["restore"] = 3
        self.write_manifest_document(document)
        with self.assertRaisesRegex(WorkflowError, "another boot-argument literal"):
            validate_boot_set(fixture_context, "restore")

    def test_restore_boot_refuses_a_changed_source_member(self):
        self.make_boot_set("restore", boot_arguments="rd=md0 -v fixture")
        fixture_context = self.make_boot_set("restore")
        document = self.manifest_document()
        component = sorted(document["signedFromSource"])[0]
        document["signedFromSource"][component]["sha256"] = "0" * 64
        self.write_manifest_document(document)
        with self.assertRaisesRegex(WorkflowError, "source firmware changed"):
            validate_boot_set(fixture_context, "restore")

    def test_restore_boot_remints_when_ibec_presents_a_new_nonce(self):
        """An unmodified iBEC may regenerate the nonce; the unsent set is re-signed."""
        boot_nonce, later_nonce = "ab" * 32, "cd" * 32
        fixture_context = self.make_boot_set("restore")
        # read 1 (sign), read 2 (changed after iBEC), read 3 (re-mint),
        # read 4 (before bootx).
        signer = FakeSigner(nonces=[boot_nonce, later_nonce, later_nonce, later_nonce])
        events: list[tuple] = []

        def fake_run(command, **_):
            events.append(("run", [str(part) for part in command]))

        def fake_direct(command, **_):
            events.append(("direct", [str(part) for part in command]))
            return type("Result", (), {"returncode": 0})()

        def fake_create(_context, im4p, _ticket, output, *, fourcc=None):
            events.append(("create", Path(output).name))
            Path(output).write_bytes(b"signed")

        signer.events = events
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=fake_run),
            patch("device_boot.create_img4", side_effect=fake_create),
            patch("device_boot.subprocess.run", side_effect=fake_direct),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot-rd", "LITER8_IRECOVERY": "/custom/irecovery"}),
            redirect_stdout(io.StringIO()),
        ):
            boot_device()

        # Two mints, one per nonce, with the iBEC upload between them.
        # Post-iBEC nonce check waits for USB re-enumeration; pre-bootx check stays immediate.
        self.assertEqual(signer.nonce_waits, [signer.QUERY_WAIT_SECONDS, 0.0])
        self.assertEqual([event for event in events if event[0] == "mint"],
                         [("mint", boot_nonce), ("mint", later_nonce)])
        ibec_uploads = [
            position for position, event in enumerate(events)
            if event[0] == "run" and event[1][:2] == ["/custom/irecovery", "-f"]
            and event[1][2].endswith("iBEC.img4")
        ]
        self.assertEqual(len(ibec_uploads), 1)
        self.assertLess(events.index(("mint", boot_nonce)), ibec_uploads[0])
        self.assertLess(ibec_uploads[0], events.index(("mint", later_nonce)))

        # iBEC was signed for the first nonce and never re-signed; every other
        # member is asserted against the second one.
        creates = [event for event in events if event[0] == "create"]
        ibec_names = [name for name in ("iBEC.img4",) if name in {event[1] for event in creates}]
        self.assertEqual(ibec_names, ["iBEC.img4"])
        assert_nonce = [
            event for event in events
            if event[0] == "direct" and "assert-nonce" in event[1]
        ]
        nonce_by_file: dict[str, list[str]] = {}
        for event in assert_nonce:
            nonce_by_file.setdefault(Path(event[1][3]).name, []).append(event[1][-1])
        self.assertEqual(nonce_by_file["iBEC.img4"], [boot_nonce])
        for name, seen in nonce_by_file.items():
            if name != "iBEC.img4":
                # Asserted once per mint: the re-signed container is the one
                # that ends up on the device, so its last check is the new nonce.
                self.assertEqual(seen, [boot_nonce, later_nonce], name)

        # The rest of the sequence is unchanged and boots for the second nonce.
        uploads = [
            Path(event[1][2]).name for event in events
            if event[0] == "run" and event[1][:2] == ["/custom/irecovery", "-f"]
        ]
        self.assertEqual(uploads[0], "iBEC.img4")
        self.assertLess(uploads.index("RestoreRamdisk.img4"), uploads.index("DeviceTree.img4"))
        self.assertLess(uploads.index("DeviceTree.img4"), uploads.index("SEP.img4"))
        self.assertEqual(
            [event[1] for event in events if event[0] == "run"][-1],
            ["/custom/irecovery", "-c",
             f"setenv boot-args {fixture_context.restore_boot_arguments}"],
        )
        self.assertEqual(events[-1], ("direct", ["/custom/irecovery", "-c", "bootx"]))

    def test_restore_boot_refuses_a_remint_failure_and_sends_nothing_else(self):
        fixture_context = self.make_boot_set("restore")
        signer = FakeSigner(
            nonces=["ab" * 32, "cd" * 32],
            ticket_error=WorkflowError("TSS refused the second ticket"),
            ticket_error_after=1,
        )
        uploads, _ = self.run_restore_expecting_failure(
            fixture_context, signer, "TSS refused the second ticket"
        )
        self.assertEqual(len(signer.ticket_requests), 1)
        # iBEC is the last thing that reached the device.
        self.assertEqual(
            [Path(command[2]).name for command in uploads
             if command[:2] == ["/custom/irecovery", "-f"]],
            ["iBEC.img4"],
        )

    def test_restore_boot_refuses_another_nonce_change_before_bootx(self):
        """Nothing can be re-signed once the kernel is on the device."""
        fixture_context = self.make_boot_set("restore")
        signer = FakeSigner(nonces=["ab" * 32, "ab" * 32, "cd" * 32])
        uploads, directs = self.run_restore_expecting_failure(
            fixture_context, signer, "different nonce before bootx"
        )
        self.assertEqual(len(signer.ticket_requests), 1)
        uploaded = [
            Path(command[2]).name for command in uploads
            if command[:2] == ["/custom/irecovery", "-f"]
        ]
        self.assertIn("Kernelcache.img4", uploaded)
        self.assertFalse(any(command[:3] == ["/custom/irecovery", "-c", "setenv boot-args"]
                             for command in uploads))
        self.assertNotIn(["/custom/irecovery", "-c", "bootx"], directs)
        # The signed staging set never outlives the boot.
        self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

    def test_restore_boot_refuses_a_ticket_failure_before_any_upload(self):
        fixture_context = self.make_boot_set("restore")
        signer = FakeSigner(ticket_error=WorkflowError("TSS refused the request"))
        uploads, _ = self.run_restore_expecting_failure(fixture_context, signer, "TSS refused")
        # iBSS went in through the transport; nothing else reached the device.
        self.assertEqual([command for command in uploads if "irecovery" in command[0]], [])

    def test_restore_boot_names_ibec_as_already_sent_when_a_remint_assert_fails(self):
        """The refusal must not claim nothing was uploaded: iBEC is running."""
        boot_nonce, later_nonce = "ab" * 32, "cd" * 32
        fixture_context = self.make_boot_set("restore")
        signer = FakeSigner(nonces=[boot_nonce, later_nonce, later_nonce])

        def fake_direct(command, **_):
            # The first pass signs cleanly; every assertion of the re-signed
            # set fails, as a ticket for the wrong nonce would.
            failed = "assert-nonce" in command and len(signer.ticket_requests) >= 2
            return type("Result", (), {"returncode": 1 if failed else 0})()

        uploads: list[list[str]] = []

        def fake_run(command, **_):
            uploads.append([str(part) for part in command])

        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=fake_run),
            patch("device_boot.create_img4"),
            patch("device_boot.subprocess.run", side_effect=fake_direct),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot-rd", "LITER8_IRECOVERY": "/custom/irecovery"}),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(
                WorkflowError, "iBEC was already uploaded and is running"
            ):
                boot_device()

        self.assertEqual(len(signer.ticket_requests), 2)
        self.assertEqual(
            [Path(command[2]).name for command in uploads
             if command[:2] == ["/custom/irecovery", "-f"]],
            ["iBEC.img4"],
        )

    def test_restore_boot_refuses_a_container_signed_for_another_nonce(self):
        fixture_context = self.make_boot_set("restore")
        uploads, _ = self.run_restore_expecting_failure(
            fixture_context, FakeSigner(), "not signed for the device nonce",
            assert_nonce_fails=True,
        )
        self.assertEqual([command for command in uploads if "irecovery" in command[0]], [])

    def run_restore_expecting_failure(self, fixture_context, signer, message, *, assert_nonce_fails=False):
        """Boot the fixture restore set and return what it did send."""
        uploads: list[list[str]] = []
        directs: list[list[str]] = []

        def fake_run(command, **_):
            uploads.append([str(part) for part in command])

        def fake_direct(command, **_):
            directs.append([str(part) for part in command])
            code = 1 if assert_nonce_fails and "assert-nonce" in command else 0
            return type("Result", (), {"returncode": code})()

        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=fake_run),
            patch("device_boot.create_img4"),
            patch("device_boot.subprocess.run", side_effect=fake_direct),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot-rd", "LITER8_IRECOVERY": "/custom/irecovery"}),
        ):
            with redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(WorkflowError, message):
                    boot_device()
        return uploads, directs

    def test_restore_build_publishes_unsigned_members_and_needs_no_ticket(self):
        """get-rd must not read a ticket: the container is signed at boot time."""
        from boot_artifacts import build_restore_boot

        components = {name: f"Firmware/{name}.im4p" for name, _, _ in PASSTHROUGH_IMG4}
        components.update({
            "Ap,RestoreTrustedExecutionMonitor": "Firmware/txm.im4p",
            "iBSS": "Firmware/dfu/iBSS.im4p", "iBEC": "Firmware/dfu/iBEC.im4p",
            "RestoreDeviceTree": "Firmware/DeviceTree.im4p",
            "RestoreKernelCache": "Firmware/kernelcache.im4p",
            "RestoreRamDisk": "Firmware/ramdisk.im4p",
        })
        source = self.work / "extracted"
        for relative in components.values():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"source:{relative}".encode())

        context = FixtureContext(
            profile_id="fixture-profile",
            work=self.work,
            state=self.work,
            source=source,
            components=components,
            restore_boot_arguments="rd=md0 -v fixture",
            optional_passthrough_firmware=frozenset(),
            restore_ibss_additional_plans=(),
            preserve_im4p_compression=False,
            normal_boot_static_trust_cache=False,
        )
        context.component = lambda name, in_cfw=False: source / components[name]
        context.extract_im4p = lambda original, output: Path(output).write_bytes(b"raw")
        context.repack_im4p = lambda original, payload, output: Path(output).write_bytes(b"repacked")
        context.apply = lambda *args, **kwargs: None

        def fake_sshrd(_context, output):
            Path(output).write_bytes(b"ramdisk")

        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("sshrd.build_sshrd", side_effect=fake_sshrd),
            # No LITER8_AP_TICKET: reading one would fail the run.
            patch.dict(os.environ, {}, clear=True),
        ):
            with redirect_stdout(io.StringIO()):
                build_restore_boot()

        root = self.work / "Ramdisk"
        document = json.loads((root / "liter8-boot.json").read_text())
        self.assertEqual(document["schema"], 2)
        self.assertEqual(document["signing"], "fresh-ticket")
        self.assertEqual(document["bootArguments"]["restore"], "rd=md0 -v fixture")
        self.assertEqual(
            set(document["unsigned"]),
            {"iBEC", "DeviceTree", "Kernelcache", "RestoreRamdisk", "TXM"},
        )
        self.assertEqual(
            set(document["signedFromSource"]),
            {name for name, _, _ in selected_passthrough(components, "restore")},
        )
        self.assertFalse((root / "iBEC.img4").exists())
        self.assertTrue((root / "iBEC.im4p").is_file())
        self.assertIn("iBEC.im4p", document["artifacts"])
        # The published set is acceptable to the device command as it stands.
        self.assertEqual(validate_boot_set(context, "restore"), root)

    def make_boot_set(self, mode, *, kernel_plan=None, txm_plan=None, components=None,
                      optional_firmware=frozenset(),
                      boot_arguments="rd=md0 -v fixture",
                      fresh_ticket=False,
                      normal_boot_arguments="-v fixture",
                      static_trust_cache=False):
        staging = self.work / "boot-staging"
        staging.mkdir()
        if components is None:
            # The iPhone 11 identity: every passthrough image plus TXM.
            components = {name: f"Firmware/{name}.im4p" for name, _, _ in PASSTHROUGH_IMG4}
            components[
                "Ap,TrustedExecutionMonitor" if mode == "normal"
                else "Ap,RestoreTrustedExecutionMonitor"
            ] = "Firmware/txm.im4p"
        source = self.work / "source"
        unsigned = None
        signed_from_source = None
        if mode == "restore" or fresh_ticket:
            unsigned = {
                "iBEC": "iBEC.im4p",
                "DeviceTree": "DeviceTree.im4p",
                "Kernelcache": "Kernelcache.im4p",
            }
            if mode == "restore":
                unsigned["RestoreRamdisk"] = "RestoreRamdisk.im4p"
            if has_txm(components, mode):
                unsigned["TXM"] = "TXM.im4p"
            names = {"iBSS.raw", *unsigned.values()}
            signed_from_source = {}
            for component, _, fourcc in selected_passthrough(
                    components, mode,
                    static_trust_cache=(static_trust_cache if mode == "normal" else False),
                    optional_firmware=optional_firmware):
                relative = components[component]
                path = source / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                data = f"source:{component}".encode()
                path.write_bytes(data)
                signed_from_source[component] = {
                    "path": relative, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(), "fourcc": fourcc,
                }
        else:
            names = {
                "iBSS.raw", "iBEC.img4", "DeviceTree.img4", "SEP.img4", "Kernelcache.img4",
                *(name for name, _, _ in selected_firmware_sequence(
                    components, mode,
                    static_trust_cache=static_trust_cache,
                    optional_firmware=optional_firmware)),
            }
        for name in names:
            (staging / name).write_bytes(f"fixture:{name}".encode())

        # The real Context has many operations, but the manifest boundary only
        # needs the selected profile, the work root and the TSS identity.
        fixture_context = FixtureContext(
            profile_id="fixture-profile",
            work=self.work,
            state=self.work,
            source=source,
            liter8=self.liter8,
            components=components,
            normal_boot_static_trust_cache=static_trust_cache,
            optional_passthrough_firmware=optional_firmware,
            restore_boot_arguments=boot_arguments,
            normal_boot_arguments=normal_boot_arguments,
            normal_ibss_additional_plans=(),
        )
        write_boot_manifest(
            fixture_context, staging, mode,
            kernel_plan=kernel_plan, txm_plan=txm_plan,
            unsigned=unsigned, signed_from_source=signed_from_source,
            fresh_ticket=fresh_ticket if mode == "normal" else None,
        )
        publish_directory(staging, self.work / "Ramdisk")
        self.fixture_context = fixture_context
        return fixture_context

    def _build_normal_fixture_context(
        self,
        *,
        with_txm: bool = True,
        static_trust_cache: bool = False,
        optional_firmware: frozenset[str] = frozenset(),
        normal_boot_arguments: str = "-v fixture",
    ):
        components = {name: f"Firmware/{name}.im4p" for name, _, _ in PASSTHROUGH_IMG4}
        if with_txm:
            components["Ap,TrustedExecutionMonitor"] = "Firmware/txm.im4p"
        for skipped in optional_firmware:
            components.pop(skipped, None)
        components.update({
            "iBSS": "Firmware/dfu/iBSS.im4p",
            "iBEC": "Firmware/dfu/iBEC.im4p",
            "LLB": "Firmware/all_flash/LLB.im4p",
            "iBoot": "Firmware/all_flash/iBoot.im4p",
            "DeviceTree": "Firmware/all_flash/DeviceTree.im4p",
            "KernelCache": "kernelcache.release.n104",
        })
        source = self.work / "extracted-normal"
        for relative in components.values():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"source:{relative}".encode())

        context = FixtureContext(
            profile_id="fixture-profile",
            work=self.work,
            state=self.work,
            source=source,
            liter8=self.liter8,
            components=components,
            normal_boot_static_trust_cache=static_trust_cache,
            optional_passthrough_firmware=optional_firmware,
            restore_boot_arguments="rd=md0 -v fixture",
            normal_boot_arguments=normal_boot_arguments,
            normal_ibss_additional_plans=("ibss-skip-display-init",),
            restore_ibss_additional_plans=(),
            preserve_im4p_compression=False,
        )
        context.component = lambda name, in_cfw=False: source / components[name]
        context.extract_im4p = lambda original, output: Path(output).write_bytes(b"raw")
        context.repack_im4p = lambda original, payload, output: Path(output).write_bytes(b"repacked")
        context.apply = lambda *args, **kwargs: None
        return context, components

    def test_normal_build_default_stays_schema_1_and_requires_ticket(self):
        context, components = self._build_normal_fixture_context(with_txm=True)
        for env in ({}, {"LITER8_FRESH_TICKET": "0"}):
            with (
                self.subTest(env=env),
                patch("boot_artifacts.Context.load", return_value=context),
                patch.dict(os.environ, env, clear=True),
                self.assertRaisesRegex(WorkflowError, "--ticket"),
            ):
                build_normal_boot()

        ticket_path = self.work / "apticket.im4m"
        ticket_path.write_bytes(b"\x30\x06\x16\x04IM4M")

        def fake_create(_ctx, _im4p, _ticket, output, *, fourcc=None):
            Path(output).write_bytes(f"img4:{fourcc or ''}".encode())

        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4", side_effect=fake_create),
            patch.dict(
                os.environ,
                {"LITER8_AP_TICKET": str(ticket_path), "LITER8_FRESH_TICKET": "0"},
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        root = self.work / "Ramdisk"
        document = json.loads((root / "liter8-boot.json").read_text())
        self.assertEqual(document["schema"], 1)
        self.assertEqual(document["mode"], "normal")
        self.assertEqual(document["kernelPlan"], "boot-jit")
        self.assertEqual(document["txmPlan"], "boot-permissive")
        self.assertNotIn("signing", document)
        self.assertNotIn("bootArguments", document)
        self.assertNotIn("unsigned", document)
        self.assertNotIn("signedFromSource", document)
        self.assertTrue((root / "iBEC.img4").is_file())
        self.assertTrue((root / "TXM.img4").is_file())
        self.assertTrue((root / "LLB.raw").is_file())
        self.assertTrue((root / "iBoot.raw").is_file())
        self.assertEqual(validate_boot_set(context, "normal"), root)
        self.assertEqual(validate_boot_set(context, "normal", fresh_ticket=False), root)

    def test_normal_build_fresh_ticket_publishes_schema_2_without_ticket_or_img4(self):
        context, components = self._build_normal_fixture_context(
            with_txm=True, normal_boot_arguments="-v serial=3"
        )
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4") as mock_create,
            patch.dict(
                os.environ,
                {
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_AP_TICKET": str(self.work / "nonexistent-stale.im4m"),
                    "LITER8_TFP0": "1",
                },
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        mock_create.assert_not_called()
        root = self.work / "Ramdisk"
        self.assertEqual(list(root.glob("*.img4")), [])
        self.assertFalse((root / "RestoreRamdisk.im4p").exists())
        for name in (
            "iBSS.raw", "LLB.raw", "iBoot.raw",
            "iBEC.im4p", "TXM.im4p", "DeviceTree.im4p", "Kernelcache.im4p",
        ):
            self.assertTrue((root / name).is_file(), name)

        document = json.loads((root / "liter8-boot.json").read_text())
        self.assertEqual(document["schema"], 2)
        self.assertEqual(document["profileID"], "fixture-profile")
        self.assertEqual(document["mode"], "normal")
        self.assertEqual(document["signing"], "fresh-ticket")
        self.assertEqual(document["kernelPlan"], "boot-tfp0")
        self.assertEqual(document["txmPlan"], "boot-permissive")
        self.assertEqual(document["bootArguments"], {"normal": "-v serial=3"})
        self.assertEqual(
            document["unsigned"],
            {
                "iBEC": "iBEC.im4p",
                "DeviceTree": "DeviceTree.im4p",
                "Kernelcache": "Kernelcache.im4p",
                "TXM": "TXM.im4p",
            },
        )
        self.assertNotIn("RestoreRamdisk", document["unsigned"])
        expected_passthrough = {
            name: fourcc
            for name, _, fourcc in selected_passthrough(components, "normal")
        }
        self.assertEqual(set(document["signedFromSource"]), set(expected_passthrough))
        for component, fourcc in expected_passthrough.items():
            record = document["signedFromSource"][component]
            self.assertEqual(record["path"], components[component])
            self.assertEqual(record["fourcc"], fourcc)
        self.assertEqual(validate_boot_set(context, "normal", fresh_ticket=True), root)

    def test_normal_build_fresh_ticket_handles_static_trust_cache_and_optional_firmware(self):
        # StaticTrustCache profile without TXM/SPTM/PMP/WCH (A12/PPL shape).
        context, components = self._build_normal_fixture_context(
            with_txm=False,
            static_trust_cache=True,
            optional_firmware=J171AAP_OPTIONAL,
        )
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4") as mock_create,
            patch.dict(os.environ, {"LITER8_FRESH_TICKET": "1"}, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        mock_create.assert_not_called()
        root = self.work / "Ramdisk"
        self.assertEqual(list(root.glob("*.img4")), [])
        self.assertFalse((root / "TXM.im4p").exists())
        document = json.loads((root / "liter8-boot.json").read_text())
        self.assertEqual(document["schema"], 2)
        self.assertEqual(document["kernelPlan"], "boot-jit")
        self.assertNotIn("txmPlan", document)
        self.assertNotIn("withSep", document)
        self.assertEqual(
            document["unsigned"],
            {
                "iBEC": "iBEC.im4p",
                "DeviceTree": "DeviceTree.im4p",
                "Kernelcache": "Kernelcache.im4p",
            },
        )
        self.assertIn("StaticTrustCache", document["signedFromSource"])
        self.assertEqual(document["signedFromSource"]["StaticTrustCache"]["fourcc"], "trst")
        self.assertNotIn("RestoreTrustCache", document["signedFromSource"])
        for absent in J171AAP_OPTIONAL:
            self.assertNotIn(absent, document["signedFromSource"])
        self.assertEqual(validate_boot_set(context, "normal", fresh_ticket=True), root)

    def test_normal_build_with_sep_selects_sep_plans_and_validates(self):
        context, _ = self._build_normal_fixture_context(with_txm=True)
        applied: list[tuple[str, str]] = []
        context.apply = lambda component, plan, *args, **kwargs: applied.append((component, plan))

        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4") as mock_create,
            patch.dict(
                os.environ,
                {"LITER8_FRESH_TICKET": "1", "LITER8_WITH_SEP": "1"},
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        mock_create.assert_not_called()
        self.assertIn(("devicetree", "normal-sep"), applied)
        self.assertIn(("kernel", "boot-sep"), applied)
        root = self.work / "Ramdisk"
        document = json.loads((root / "liter8-boot.json").read_text())
        self.assertEqual(document["kernelPlan"], "boot-sep")
        self.assertIs(document["withSep"], True)
        self.assertEqual(validate_boot_set(context, "normal", fresh_ticket=True), root)

    def test_write_boot_manifest_rejects_inconsistent_fresh_ticket_arguments(self):
        staging = self.work / "manifest-check"
        staging.mkdir()
        (staging / "iBSS.raw").write_bytes(b"ibss")
        context = FixtureContext(
            profile_id="fixture-profile",
            work=self.work,
            state=self.work,
            source=self.work / "source",
            liter8=self.liter8,
            components={},
            normal_boot_static_trust_cache=False,
            optional_passthrough_firmware=frozenset(),
            restore_boot_arguments="rd=md0 -v fixture",
            normal_boot_arguments="-v fixture",
        )
        with self.assertRaisesRegex(WorkflowError, "unsigned and source member sets"):
            write_boot_manifest(context, staging, "normal", fresh_ticket=True)
        with self.assertRaisesRegex(WorkflowError, "cannot carry unsigned"):
            write_boot_manifest(
                context, staging, "normal",
                unsigned={"iBEC": "iBEC.im4p"},
                signed_from_source={},
                fresh_ticket=False,
            )

    def test_validate_boot_set_rejects_cross_schema_and_cross_mode_mismatches(self):
        # Schema 2 normal rejected when fresh_ticket=False; accepted when True.
        ctx_s2 = self.make_boot_set("normal", fresh_ticket=True, kernel_plan="boot-jit")
        with self.assertRaisesRegex(
            WorkflowError,
            r"fw boot --fresh-ticket.*fw get-boot without --fresh-ticket",
        ):
            validate_boot_set(ctx_s2, "normal", fresh_ticket=False)
        with self.assertRaisesRegex(WorkflowError, "expected restore"):
            validate_boot_set(ctx_s2, "restore")

        # Schema 1 normal rejected when fresh_ticket=True.
        ctx_s1 = self.make_boot_set("normal", fresh_ticket=False, kernel_plan="boot-jit")
        with self.assertRaisesRegex(
            WorkflowError,
            r"fw get-boot --fresh-ticket.*fw boot without --fresh-ticket",
        ):
            validate_boot_set(ctx_s1, "normal", fresh_ticket=True)
        with self.assertRaisesRegex(WorkflowError, "expected restore"):
            validate_boot_set(ctx_s1, "restore")

        # Restore schema 2 rejected as normal (both fresh_ticket=False and True).
        ctx_rd = self.make_boot_set("restore")
        for fresh in (False, True):
            with self.subTest(fresh_ticket=fresh):
                with self.assertRaisesRegex(WorkflowError, "expected normal"):
                    validate_boot_set(ctx_rd, "normal", fresh_ticket=fresh)

        # Boolean schema (True == 1 in Python) must be rejected.
        ctx_bool = self.make_boot_set("normal", fresh_ticket=False, kernel_plan="boot-jit")
        doc = self.manifest_document()
        doc["schema"] = True
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, "unsupported Ramdisk boot manifest"):
            validate_boot_set(ctx_bool, "normal", fresh_ticket=False)

    def test_fresh_ticket_normal_validation_enforces_literals_members_and_digests(self):
        # Boot-arg and --serial mismatch checks.
        base = "-v fixture"
        serial = f"{base} serial=3"
        ctx_base = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit", normal_boot_arguments=base
        )
        doc = self.manifest_document()
        doc["bootArguments"]["normal"] = serial
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(
            WorkflowError, "manifest was built with --serial and this boot was not"
        ):
            validate_boot_set(ctx_base, "normal", fresh_ticket=True)

        ctx_serial = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit", normal_boot_arguments=serial
        )
        doc = self.manifest_document()
        doc["bootArguments"]["normal"] = base
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(
            WorkflowError, "manifest was built without --serial and this boot passes it"
        ):
            validate_boot_set(ctx_serial, "normal", fresh_ticket=True)

        # RestoreRamdisk in normal unsigned is rejected.
        ctx = self.make_boot_set("normal", fresh_ticket=True, kernel_plan="boot-jit")
        doc = self.manifest_document()
        doc["unsigned"]["RestoreRamdisk"] = "RestoreRamdisk.im4p"
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, "unknown members: RestoreRamdisk"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

        # Missing TXM when identity has TXM is rejected.
        ctx = self.make_boot_set("normal", fresh_ticket=True, kernel_plan="boot-jit")
        doc = self.manifest_document()
        del doc["unsigned"]["TXM"]
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, "missing members: TXM"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

        # Unexpected TXM on a non-TXM board is rejected.
        no_txm_components = {
            name: f"Firmware/{name}.im4p" for name in (
                "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                "RestoreTrustCache", "SIO", "SEP",
            )
        }
        ctx_no_txm = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit",
            components=no_txm_components, optional_firmware=J171AAP_OPTIONAL,
        )
        doc = self.manifest_document()
        doc["unsigned"]["TXM"] = "TXM.im4p"
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, "unexpected members: TXM"):
            validate_boot_set(ctx_no_txm, "normal", fresh_ticket=True)

        # Path traversal in unsigned member is rejected.
        ctx = self.make_boot_set("normal", fresh_ticket=True, kernel_plan="boot-jit")
        doc = self.manifest_document()
        doc["unsigned"]["iBEC"] = "../escape.im4p"
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, "not a file name: iBEC"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

        # Tampered unsigned file is rejected.
        ctx = self.make_boot_set("normal", fresh_ticket=True, kernel_plan="boot-jit")
        (self.work / "Ramdisk/Kernelcache.im4p").write_bytes(b"tampered")
        with self.assertRaisesRegex(WorkflowError, "changed after generation: Kernelcache.im4p"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

        # Tampered source file is rejected.
        ctx = self.make_boot_set("normal", fresh_ticket=True, kernel_plan="boot-jit")
        doc = self.manifest_document()
        first_component = sorted(doc["signedFromSource"])[0]
        (self.work / "source" / doc["signedFromSource"][first_component]["path"]).write_bytes(
            b"tampered-source"
        )
        with self.assertRaisesRegex(WorkflowError, f"source firmware changed.*{first_component}"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

        # Wrong trust cache in signedFromSource is rejected.
        ctx_static = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit", static_trust_cache=True
        )
        self.assertEqual(validate_boot_set(ctx_static, "normal", fresh_ticket=True), self.work / "Ramdisk")
        ctx_static.normal_boot_static_trust_cache = False
        with self.assertRaisesRegex(WorkflowError, "another firmware member set"):
            validate_boot_set(ctx_static, "normal", fresh_ticket=True)

    def test_normal_fresh_ticket_boot_signs_skips_ramdisk_and_sets_boot_arguments(self):
        normal_args = "-v serial=3"
        fixture_context = self.make_boot_set(
            "normal",
            fresh_ticket=True,
            kernel_plan="boot-jit",
            txm_plan="boot-permissive",
            normal_boot_arguments=normal_args,
            static_trust_cache=True,
        )
        signer = FakeSigner()
        events: list[tuple] = []

        def fake_run(command, **_):
            events.append(("run", [str(part) for part in command]))

        def fake_direct(command, **_):
            events.append(("direct", [str(part) for part in command]))
            return type("Result", (), {"returncode": 0})()

        def fake_create(_context, im4p, _ticket, output, *, fourcc=None):
            events.append(("create", Path(im4p).name, Path(output).name, fourcc))
            Path(output).parent.mkdir(parents=True, exist_ok=True)
            Path(output).write_bytes(b"signed")

        signer.events = events
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=fake_run),
            patch("device_boot.create_img4", side_effect=fake_create),
            patch("device_boot.subprocess.run", side_effect=fake_direct),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(
                os.environ,
                {
                    "LITER8_FW_ACTION": "boot",
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_IRECOVERY": "/custom/irecovery",
                },
            ),
            redirect_stdout(io.StringIO()),
        ):
            boot_device()

        # Passes mode="normal" and euicc_retry=False, never RestoreRamdisk.
        self.assertEqual(signer.modes, ["normal"])
        self.assertFalse(signer.euicc_retry)
        self.assertEqual(signer.ticket_requests, [
            (signer.ap_nonce, signer.sep_nonce, "http://127.0.0.1:1"),
        ])

        created = {event[2]: event[3] for event in events if event[0] == "create"}
        self.assertNotIn("RestoreRamdisk.img4", created)
        self.assertNotIn("RestoreTrustCache.img4", created)
        self.assertEqual(created["StaticTrustCache.img4"], "trst")
        self.assertEqual(created["DeviceTree.img4"], "rdtr")
        self.assertEqual(created["Kernelcache.img4"], "rkrn")
        self.assertIsNone(created["iBEC.img4"])
        self.assertIsNone(created["TXM.img4"])

        assert_nonce = [
            event for event in events
            if event[0] == "direct" and "assert-nonce" in event[1]
        ]
        self.assertEqual(len(assert_nonce), len(created))

        uploads = [
            Path(event[1][2]).name for event in events
            if event[0] == "run" and event[1][:2] == ["/custom/irecovery", "-f"]
        ]
        commands = [
            event[1][2] for event in events
            if event[0] == "run" and event[1][:2] == ["/custom/irecovery", "-c"]
        ]
        self.assertNotIn("RestoreRamdisk.img4", uploads)
        self.assertNotIn("ramdisk", commands)
        self.assertIn("StaticTrustCache.img4", uploads)
        self.assertLess(uploads.index("DeviceTree.img4"), uploads.index("SEP.img4"))
        self.assertLess(uploads.index("SEP.img4"), uploads.index("Kernelcache.img4"))

        last_run = [event[1] for event in events if event[0] == "run"][-1]
        self.assertEqual(last_run, ["/custom/irecovery", "-c", f"setenv boot-args {normal_args}"])
        self.assertEqual(events[-1], ("direct", ["/custom/irecovery", "-c", "bootx"]))
        self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

    def test_normal_fresh_ticket_boot_remints_on_nonce_rotation_and_cleans_on_failure(self):
        boot_nonce, later_nonce = "ab" * 32, "cd" * 32
        fixture_context = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit"
        )
        signer = FakeSigner(nonces=[boot_nonce, later_nonce, later_nonce, later_nonce])
        events: list[tuple] = []

        def fake_run(command, **_):
            events.append(("run", [str(part) for part in command]))

        def fake_direct(command, **_):
            events.append(("direct", [str(part) for part in command]))
            return type("Result", (), {"returncode": 0})()

        def fake_create(_context, im4p, _ticket, output, *, fourcc=None):
            events.append(("create", Path(output).name))
            Path(output).write_bytes(b"signed")

        signer.events = events
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=fake_run),
            patch("device_boot.create_img4", side_effect=fake_create),
            patch("device_boot.subprocess.run", side_effect=fake_direct),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(
                os.environ,
                {
                    "LITER8_FW_ACTION": "boot",
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_IRECOVERY": "/custom/irecovery",
                },
            ),
            redirect_stdout(io.StringIO()),
        ):
            boot_device()

        self.assertEqual(
            [event for event in events if event[0] == "mint"],
            [("mint", boot_nonce), ("mint", later_nonce)],
        )
        self.assertEqual(signer.modes, ["normal", "normal"])
        assert_nonce = [
            event for event in events
            if event[0] == "direct" and "assert-nonce" in event[1]
        ]
        nonce_by_file: dict[str, list[str]] = {}
        for event in assert_nonce:
            nonce_by_file.setdefault(Path(event[1][3]).name, []).append(event[1][-1])
        self.assertEqual(nonce_by_file["iBEC.img4"], [boot_nonce])
        self.assertEqual(nonce_by_file["Kernelcache.img4"], [boot_nonce, later_nonce])
        self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

        # Failure before bootx aborts without bootx/setenv and removes staging.
        failing_signer = FakeSigner(nonces=["ab" * 32, "ab" * 32, "cd" * 32])
        failing_runs: list[list[str]] = []
        failing_directs: list[list[str]] = []
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=lambda cmd, **_: failing_runs.append([str(x) for x in cmd])),
            patch("device_boot.create_img4"),
            patch(
                "device_boot.subprocess.run",
                side_effect=lambda cmd, **_: (
                    failing_directs.append([str(x) for x in cmd]),
                    type("Result", (), {"returncode": 0})(),
                )[1],
            ),
            patch("device_boot._signing_module", return_value=failing_signer),
            patch("device_boot.time.sleep"),
            patch.dict(
                os.environ,
                {
                    "LITER8_FW_ACTION": "boot",
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_IRECOVERY": "/custom/irecovery",
                },
            ),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(WorkflowError, "different nonce before bootx"):
                boot_device()
        self.assertFalse(any("setenv boot-args" in " ".join(cmd) for cmd in failing_runs))
        self.assertNotIn(["/custom/irecovery", "-c", "bootx"], failing_directs)
        self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

    def test_normal_default_boot_does_not_invoke_tss_or_send_boot_args(self):
        fixture_context = self.make_boot_set(
            "normal", fresh_ticket=False, kernel_plan="boot-jit", txm_plan="boot-permissive"
        )
        for env_flag in (None, "0"):
            runs: list[list[str]] = []
            directs: list[list[str]] = []
            env = {
                "LITER8_FW_ACTION": "boot",
                "LITER8_IRECOVERY": "/custom/irecovery",
            }
            if env_flag is not None:
                env["LITER8_FRESH_TICKET"] = env_flag
            with (
                self.subTest(fresh_ticket_env=env_flag),
                patch("device_boot.Context.load", return_value=fixture_context),
                patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
                patch("device_boot.run", side_effect=lambda cmd, **_: runs.append([str(x) for x in cmd])),
                patch(
                    "device_boot.subprocess.run",
                    side_effect=lambda cmd, **_: (
                        directs.append([str(x) for x in cmd]),
                        type("Result", (), {"returncode": 0})(),
                    )[1],
                ),
                patch("device_boot._signing_module", side_effect=AssertionError("must not sign")),
                patch("device_boot.time.sleep"),
                patch.dict(os.environ, env, clear=True),
                redirect_stdout(io.StringIO()),
            ):
                boot_device()

            self.assertFalse(any("setenv boot-args" in " ".join(cmd) for cmd in runs))
            self.assertFalse(any(cmd[:2] == ["/custom/irecovery", "-c"] and cmd[2] == "ramdisk" for cmd in runs))
            self.assertIn(
                ["/custom/irecovery", "-f", str(self.work / "Ramdisk/iBEC.img4")],
                runs,
            )
            self.assertEqual(directs[-1], ["/custom/irecovery", "-c", "bootx"])
            self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

    def test_normal_build_fresh_ticket_d331_optional_and_failure_keeps_prior_ramdisk(self):
        d331_optional = frozenset({"Ap,SecurePageTableMonitor", "PMP"})
        context, _ = self._build_normal_fixture_context(
            with_txm=False,
            static_trust_cache=False,
            optional_firmware=d331_optional,
        )
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4") as mock_create,
            patch.dict(os.environ, {"LITER8_FRESH_TICKET": "1"}, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()
        mock_create.assert_not_called()
        root = self.work / "Ramdisk"
        document = json.loads((root / "liter8-boot.json").read_text())
        self.assertIn("WCHFirmwareUpdater", document["signedFromSource"])
        self.assertIn("RestoreTrustCache", document["signedFromSource"])
        self.assertNotIn("Ap,SecurePageTableMonitor", document["signedFromSource"])
        self.assertNotIn("PMP", document["signedFromSource"])
        self.assertNotIn("txmPlan", document)
        self.assertEqual(validate_boot_set(context, "normal", fresh_ticket=True), root)

        prior_manifest = (root / "liter8-boot.json").read_bytes()

        def failing_apply(component, *_args, **_kwargs):
            if component == "kernel":
                raise WorkflowError("synthetic kernel failure")

        context.apply = failing_apply
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch.dict(os.environ, {"LITER8_FRESH_TICKET": "1"}, clear=True),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(WorkflowError, "synthetic kernel failure"),
        ):
            build_normal_boot()
        self.assertEqual((root / "liter8-boot.json").read_bytes(), prior_manifest)
        self.assertEqual(list(self.work.glob("boot-staging-*")), [])

    def test_normal_fresh_ticket_boot_refuses_ticket_and_remint_failures(self):
        fixture_context = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit"
        )

        # Initial ticket failure: zero irecovery uploads, staging cleaned up.
        uploads_before: list[list[str]] = []
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=lambda cmd, **_: uploads_before.append([str(x) for x in cmd])),
            patch("device_boot.create_img4"),
            patch("device_boot.subprocess.run", side_effect=lambda cmd, **_: type("Result", (), {"returncode": 0})()),
            patch("device_boot._signing_module", return_value=FakeSigner(ticket_error=WorkflowError("TSS refused"))),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot", "LITER8_FRESH_TICKET": "1", "LITER8_IRECOVERY": "/custom/irecovery"}),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(WorkflowError, "TSS refused"),
        ):
            boot_device()
        self.assertEqual([cmd for cmd in uploads_before if "irecovery" in cmd[0]], [])
        self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

        # Post-iBEC remint failure: only iBEC.img4 uploaded, staging cleaned up.
        uploads_after: list[list[str]] = []
        remint_fail_signer = FakeSigner(
            nonces=["ab" * 32, "cd" * 32],
            ticket_error=WorkflowError("TSS refused remint"),
            ticket_error_after=1,
        )
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=lambda cmd, **_: uploads_after.append([str(x) for x in cmd])),
            patch("device_boot.create_img4"),
            patch("device_boot.subprocess.run", side_effect=lambda cmd, **_: type("Result", (), {"returncode": 0})()),
            patch("device_boot._signing_module", return_value=remint_fail_signer),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot", "LITER8_FRESH_TICKET": "1", "LITER8_IRECOVERY": "/custom/irecovery"}),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(WorkflowError, "TSS refused remint"),
        ):
            boot_device()
        self.assertEqual(
            [Path(cmd[2]).name for cmd in uploads_after if cmd[:2] == ["/custom/irecovery", "-f"]],
            ["iBEC.img4"],
        )
        self.assertEqual(list(Path(self.work).glob("fresh-signing-*")), [])

    def test_normal_fresh_ticket_boot_without_txm_and_with_restore_trust_cache(self):
        no_txm_components = {
            name: f"Firmware/{name}.im4p" for name in (
                "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
                "RestoreTrustCache", "SIO", "SEP",
            )
        }
        fixture_context = self.make_boot_set(
            "normal",
            fresh_ticket=True,
            kernel_plan="boot-jit",
            components=no_txm_components,
            optional_firmware=J171AAP_OPTIONAL,
            static_trust_cache=False,
        )
        signer = FakeSigner()
        created: list[tuple[str, str | None]] = []
        runs: list[list[str]] = []
        directs: list[list[str]] = []

        def fake_create(_context, _im4p, _ticket, output, *, fourcc=None):
            created.append((Path(output).name, fourcc))
            Path(output).write_bytes(b"signed")

        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run", side_effect=lambda cmd, **_: runs.append([str(x) for x in cmd])),
            patch("device_boot.create_img4", side_effect=fake_create),
            patch("device_boot.subprocess.run", side_effect=lambda cmd, **_: (directs.append([str(x) for x in cmd]), type("Result", (), {"returncode": 0})())[1]),
            patch("device_boot._signing_module", return_value=signer),
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot", "LITER8_FRESH_TICKET": "1", "LITER8_IRECOVERY": "/custom/irecovery"}),
            redirect_stdout(io.StringIO()),
        ):
            boot_device()

        created_map = dict(created)
        self.assertNotIn("TXM.img4", created_map)
        self.assertNotIn("RestoreRamdisk.img4", created_map)
        self.assertEqual(created_map["RestoreTrustCache.img4"], "rtsc")
        uploads = [Path(cmd[2]).name for cmd in runs if cmd[:2] == ["/custom/irecovery", "-f"]]
        self.assertIn("RestoreTrustCache.img4", uploads)
        self.assertNotIn("TXM.img4", uploads)
        self.assertNotIn("RestoreRamdisk.img4", uploads)
        self.assertEqual(runs[-1], ["/custom/irecovery", "-c", f"setenv boot-args {fixture_context.normal_boot_arguments}"])
        self.assertEqual(directs[-1], ["/custom/irecovery", "-c", "bootx"])

    def test_fresh_ticket_normal_validation_rejects_malformed_boot_args_and_source_records(self):
        ctx = self.make_boot_set(
            "normal", fresh_ticket=True, kernel_plan="boot-jit", normal_boot_arguments="-v fixture"
        )
        base_doc = self.manifest_document()

        for bad_args in (
            None,
            {"restore": "-v fixture"},
            {"normal": 42},
            {"normal": "-v other serial=3"},
        ):
            doc = copy.deepcopy(base_doc)
            if bad_args is None:
                del doc["bootArguments"]
            else:
                doc["bootArguments"] = bad_args
            self.write_manifest_document(doc)
            with self.subTest(bad_args=bad_args):
                with self.assertRaisesRegex(WorkflowError, "another boot-argument literal") as raised:
                    validate_boot_set(ctx, "normal", fresh_ticket=True)
                self.assertNotIn("manifest was built with --serial", str(raised.exception))

        doc = copy.deepcopy(base_doc)
        first = sorted(doc["signedFromSource"])[0]
        doc["signedFromSource"][first]["fourcc"] = "bad4"
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, f"wrong fourcc for {first}"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

        doc = copy.deepcopy(base_doc)
        doc["signedFromSource"][first]["path"] = "../outside.im4p"
        self.write_manifest_document(doc)
        with self.assertRaisesRegex(WorkflowError, "from another path"):
            validate_boot_set(ctx, "normal", fresh_ticket=True)

    def manifest_document(self):
        return json.loads((self.work / "Ramdisk/liter8-boot.json").read_text())

    def write_manifest_document(self, document):
        (self.work / "Ramdisk/liter8-boot.json").write_text(json.dumps(document))

class MeasureGuardsTests(unittest.TestCase):
    """`survey --guards` turns an extracted IPSW into a profile to paste.

    The decrypt and mount are macOS tools on an 8 GB image, so these cover the
    parts that decide what the printed profile says.
    """

    @staticmethod
    def manifest(identities):
        return {
            "ProductVersion": "27.0",
            "ProductBuildVersion": "24A437",
            "SupportedProductTypes": ["iPhone12,3", "iPhone12,5"],
            "BuildIdentities": identities,
        }

    @staticmethod
    def identity(device_class, board, product, behavior="Erase", os_path="OS.dmg.aea"):
        return {
            "ApBoardID": board,
            "ApChipID": "0x8030",
            "Ap,ProductType": product,
            "Info": {"DeviceClass": device_class, "RestoreBehavior": behavior},
            "Manifest": {"OS": {"Info": {"Path": os_path}}},
        }

    def test_boards_deduplicates_each_board(self):
        # Erase and Update are separate identities for the same hardware.
        manifest = self.manifest([
            self.identity("d421ap", "0x06", "iPhone12,3"),
            self.identity("d421ap", "0x06", "iPhone12,3", behavior="Update"),
            self.identity("d431ap", "0x02", "iPhone12,5"),
        ])
        found = measure_guards.boards(manifest)
        self.assertEqual(
            sorted(b["deviceClass"] for b in found), ["d421ap", "d431ap"]
        )
        self.assertEqual(sorted(b["boardID"] for b in found), ["0x02", "0x06"])

    def test_boards_ignores_non_erase_identities(self):
        manifest = self.manifest([
            self.identity("d421ap", "0x06", "iPhone12,3", behavior="Update"),
        ])
        self.assertEqual(measure_guards.boards(manifest), [])

    def test_product_type_comes_from_the_build_identity(self):
        # SupportedProductTypes lists both, so only Ap,ProductType can say
        # which board is which.
        manifest = self.manifest([
            self.identity("d421ap", "0x06", "iPhone12,3"),
            self.identity("d431ap", "0x02", "iPhone12,5"),
        ])
        self.assertEqual(
            measure_guards.product_type_for(manifest, "d421ap"), "iPhone12,3"
        )
        self.assertEqual(
            measure_guards.product_type_for(manifest, "d431ap"), "iPhone12,5"
        )

    def test_product_type_refuses_an_unknown_board(self):
        manifest = self.manifest([self.identity("d421ap", "0x06", "iPhone12,3")])
        with self.assertRaises(WorkflowError):
            measure_guards.product_type_for(manifest, "n104ap")

    def test_emit_prints_one_profile_per_board_sharing_the_guards(self):
        manifest = self.manifest([
            self.identity("d421ap", "0x06", "iPhone12,3"),
            self.identity("d431ap", "0x02", "iPhone12,5"),
        ])
        guards = {
            "launchdSHA256": "a" * 64,
            "launchdCacheSHA256": "b" * 64,
            "launchdCacheDaemonCount": 729,
            "setupControllerMethodCount": 66,
        }
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            measure_guards.emit(manifest, Path("/x/iPhone12,3,iPhone12,5_27.0_24A437_Restore"), guards)
        output = buffer.getvalue()

        self.assertEqual(output.count("DeviceWorkflowProfile("), 2)
        self.assertIn('id: "iphone12,3-d421ap-24A437"', output)
        self.assertIn('id: "iphone12,5-d431ap-24A437"', output)
        self.assertIn("boardID: 0x06", output)
        self.assertIn("boardID: 0x02", output)
        # One root filesystem serves both boards, so the guards repeat.
        self.assertEqual(output.count(f'launchdCacheSHA256: "{"b" * 64}"'), 2)
        self.assertEqual(output.count("launchdCacheDaemonCount: 729"), 2)
        # Neither of these is measurable from the firmware files.
        self.assertEqual(output.count("validationState: .experimental"), 2)
        self.assertEqual(output.count("normalIBSSAdditionalPlans: []"), 2)
        self.assertIn(
            'extractedDirectoryName: "iPhone12,3,iPhone12,5_27.0_24A437_Restore"', output
        )

    def test_measure_reads_the_launchd_guards_off_a_mount(self):
        with tempfile.TemporaryDirectory() as scratch:
            mount = Path(scratch)
            (mount / "sbin").mkdir()
            (mount / "System/Library/xpc").mkdir(parents=True)
            (mount / "Applications/Setup.app").mkdir(parents=True)
            (mount / "sbin/launchd").write_bytes(b"launchd")
            cache = {"LaunchDaemons": {f"d{i}": {"Label": f"l{i}"} for i in range(3)}}
            (mount / "System/Library/xpc/launchd.plist").write_bytes(plistlib.dumps(cache))
            (mount / "Applications/Setup.app/Setup").write_bytes(b"setup")

            with patch.object(measure_guards, "setup_controller_count", return_value=66):
                guards = measure_guards.measure(mount)

            self.assertEqual(
                guards["launchdSHA256"], hashlib.sha256(b"launchd").hexdigest()
            )
            self.assertEqual(guards["launchdCacheDaemonCount"], 3)
            self.assertEqual(guards["setupControllerMethodCount"], 66)

    def test_measure_names_the_file_a_root_filesystem_is_missing(self):
        with tempfile.TemporaryDirectory() as scratch:
            with self.assertRaises(WorkflowError) as raised:
                measure_guards.measure(Path(scratch))
            self.assertIn("sbin/launchd", str(raised.exception))


# The signer is a local module, resolved through the sys.path entry above.
import fresh_ticket  # noqa: E402


class FakeProxy:
    """Popen stand-in that publishes readiness like the real TSS proxy."""

    instances: list = []

    def __init__(self, command, **kwargs):
        self.command = command
        self.pid = 4242
        self.returncode = None
        ready = Path(command[command.index("--ready-file") + 1])
        ready.write_text(json.dumps({"pid": self.pid, "port": 60001}))
        FakeProxy.instances.append(self)

    def poll(self):
        return None

    def terminate(self):
        self.returncode = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.returncode = -9


class FreshTicketTests(unittest.TestCase):
    """boot-rd mints its ticket for the nonce the device presents."""

    NONCE = "ab" * 32
    SEP_NONCE = "cd" * 32
    ECID = 1234567

    # The scalar keys libtatsu writes from its own constants, before any
    # identity key (src/tss.c:118-141, tss_request_add_common_tags at :435-449,
    # tss_request_add_ap_img4_tags at :336-397).
    BASE_KEYS = (
        "@HostPlatformInfo", "@VersionInfo", "@UUID", "@ApImg4Ticket",
        "ApECID", "ApNonce", "ApSecurityMode", "ApProductionMode",
        "ApChipID", "ApBoardID", "UniqueBuildID",
    )

    # Typed out from libtatsu src/tss.c @ 5d31f58 independently of the module
    # tuple, so an edit to one side without the other fails here on the host
    # instead of silently changing what the device is sent.
    WIRE_IDENTITY_KEYS = (
        "Ap,OSEnvironment", "Ap,OSLongVersion", "Ap,OSReleaseType",
        "Ap,ProductMarketingVersion", "Ap,ProductType", "Ap,SDKPlatform",
        "Ap,Target", "Ap,TargetType", "Ap,Timestamp", "ApSecurityDomain",
        "NeRDEpoch", "PearlCertificationRootPub", "AllowNeRDBoot",
    )

    # Every identity key the pre-d331 builder copied onto the wire, grouped by
    # the plist type libtatsu copies it as. All of them must be inert now.
    LEGACY_UINT_KEYS = (
        "Ap,OSEnvironment", "ApSecurityDomain", "BMU,BoardID", "BMU,ChipID",
        "BbChipID", "SE,ChipID", "Savage,ChipID", "Savage,PatchEpoch",
        "Yonkers,BoardID", "Yonkers,ChipID", "Yonkers,PatchEpoch",
        "Rap,BoardID", "Rap,ChipID", "Rap,SecurityDomain", "Baobab,BoardID",
        "Baobab,ChipID", "Baobab,ManifestEpoch", "Baobab,SecurityDomain",
        "eUICC,ChipID", "NeRDEpoch", "Timer,BoardID,1", "Timer,BoardID,2",
        "Timer,ChipID,1", "Timer,ChipID,2", "Timer,SecurityDomain,1",
        "Timer,SecurityDomain,2", "Cryptex1,ChipID", "Cryptex1,Type",
        "Cryptex1,SubType", "Cryptex1,ProductClass", "Cryptex1,UseProductClass",
        "Cryptex1,NonceDomain", "Cryptex1,Version",
        "Cryptex1,PreauthorizationVersion", "Cryptex1,FakeRoot",
        "USBPortController1,BoardID", "USBPortController1,ChipID",
        "USBPortController1,SecurityDomain",
    )
    LEGACY_STRING_KEYS = (
        "Ap,OSLongVersion", "Ap,OSReleaseType", "Ap,ProductMarketingVersion",
        "Ap,ProductType", "Ap,SDKPlatform", "Ap,Target", "Ap,TargetType",
        "Ap,Timestamp",
    )
    LEGACY_DATA_KEYS = (
        "BbProvisioningManifestKeyHash", "BbActivationManifestKeyHash",
        "BbCalibrationManifestKeyHash", "BbFactoryActivationManifestKeyHash",
        "BbFDRSecurityKeyHash", "BbSkeyId", "PearlCertificationRootPub",
        "Cryptex1,SystemOS", "Cryptex1,SystemVolume",
        "Cryptex1,SystemTrustCache", "Cryptex1,AppOS", "Cryptex1,AppVolume",
        "Cryptex1,AppTrustCache", "Cryptex1,MobileAssetBrainOS",
        "Cryptex1,MobileAssetBrainVolume", "Cryptex1,MobileAssetBrainTrustCache",
    )

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.work = self.root / "work"
        self.source = self.root / "source"
        self.work.mkdir()
        self.source.mkdir()
        self.liter8 = self.root / "liter8"
        self.liter8.touch()
        self.components = {
            "iBSS": "Firmware/dfu/iBSS.im4p",
            "iBEC": "Firmware/dfu/iBEC.im4p",
            "RestoreDeviceTree": "Firmware/all_flash/DeviceTree.im4p",
            "RestoreKernelCache": "kernelcache.release.n104",
            "RestoreRamDisk": "038-00001-001.dmg",
        }
        self.context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components=dict(self.components),
            liter8=self.liter8,
            resources=SCRIPTS.parent,
            restore_boot_arguments="rd=md0 -v fixture",
            tss={
                "productType": "iPhone12,1",
                "deviceClass": "n104ap",
                "build": "22H390",
                "productVersion": "18.2",
                "boardID": 0x1A,
                "chipID": 0x8020,
            },
        )

    def tearDown(self):
        self.temporary.cleanup()

    # --- fixtures ---------------------------------------------------------

    @staticmethod
    def der(identifier: bytes, payload: bytes) -> bytes:
        """Minimal definite-length DER, enough for a synthetic IM4M."""
        length = len(payload)
        if length < 0x80:
            header = bytes([length])
        elif length < 0x100:
            header = bytes([0x81, length])
        elif length < 0x10000:
            header = bytes([0x82, length >> 8, length & 0xFF])
        else:
            raise AssertionError("fixture element is too large")
        return identifier + header + payload

    def im4m(self, nonce: bytes | None) -> bytes:
        """Build the manifest layout img4tool reads: MANB > MANP > BNCH."""
        private = b"\xff\x01"  # private class, constructed, high tag number
        if nonce is None:
            # A property that is not BNCH: the walk must find nothing.
            description = self.der(
                b"\xff\x02", self.der(b"\x16", b"BORD") + self.der(b"\x02", b"\x00")
            )
        else:
            description = self.der(
                b"\xff\x02", self.der(b"\x16", b"BNCH") + self.der(b"\x04", nonce)
            )
        manp = self.der(private, self.der(b"\x16", b"MANP") + self.der(b"\x31", description))
        manb = self.der(private, self.der(b"\x16", b"MANB") + self.der(b"\x31", manp))
        return self.der(
            b"\x30",
            self.der(b"\x16", b"IM4M") + self.der(b"\x02", b"\x00")
            + self.der(b"\x31", manb),
        )

    def tss_response(self, ticket: bytes | None) -> bytes:
        document = {} if ticket is None else {"ApImg4Ticket": ticket}
        encoded = quote_from_bytes(plistlib.dumps(document))
        return b"STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=" + encoded.encode()

    def identity(self, *, baseboard: str = "Erase Install (IPSW)", paths=None) -> dict:
        """A synthetic build identity shaped like a real BuildManifest one."""
        paths = dict(paths or self.components)
        return {
            "ApBoardID": 0x1A,
            "ApChipID": 0x8020,
            "ApSecurityDomain": 1,
            "UniqueBuildID": b"\x11" * 20,
            "Info": {"DeviceClass": "n104ap", "Variant": baseboard},
            "Manifest": {
                "iBSS": {
                    "Digest": b"\x01" * 20,
                    "Trusted": True,
                    "Info": {"Path": paths["iBSS"]},
                },
                "iBEC": {"Digest": b"\x04" * 20, "Info": {"Path": paths["iBEC"]}},
                "RestoreDeviceTree": {
                    "Digest": b"\x05" * 20,
                    "Info": {"Path": paths["RestoreDeviceTree"]},
                },
                "RestoreRamDisk": {
                    "Digest": b"\x06" * 20,
                    "Info": {"Path": paths["RestoreRamDisk"]},
                },
                "RestoreKernelCache": {
                    "Digest": b"\x02" * 20,
                    "Info": {
                        "Path": paths["RestoreKernelCache"],
                        "RestoreRequestRules": [{
                            "Conditions": {"ApRawProductionMode": True},
                            "Actions": {"EPRO": True, "ESEC": False},
                        }],
                    },
                },
                "BasebandFirmware": {"Info": {}},
                "Diags": {"Info": {}},
                "Untrusted": {"Digest": b"\x03" * 20, "Info": {}},
            },
        }

    def legacy_identity(self) -> dict:
        """An identity carrying every key the pre-d331 builder sent, plus the
        two conditionals libtatsu derives from NeRDEpoch and RequiresUIDMode.
        """
        identity = self.identity()
        identity.update(dict.fromkeys(self.LEGACY_UINT_KEYS, 0x1234))
        identity.update(dict.fromkeys(self.LEGACY_STRING_KEYS, "fixture"))
        identity.update(dict.fromkeys(self.LEGACY_DATA_KEYS, b"\x02" * 20))
        identity["AllowNeRDBoot"] = True
        identity["Info"] = dict(identity["Info"], RequiresUIDMode=True)
        return identity

    def write_manifest(self, *identities: dict) -> None:
        (self.source / "BuildManifest.plist").write_bytes(
            plistlib.dumps({"BuildIdentities": list(identities)})
        )

    @staticmethod
    def completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(
            args=["irecovery", "-q"], returncode=returncode, stdout=stdout, stderr=""
        )

    # --- device reads -----------------------------------------------------

    def test_reads_the_nonce_from_the_recovery_descriptor(self):
        query = (
            "CPID: 32784\nBDID: 26\nECID: 1234567\nSRNM: [SERIAL]\n"
            f"NONC: {self.NONCE.upper()}\nSNON: {self.SEP_NONCE}\n"
        )
        with patch("fresh_ticket.subprocess.run", return_value=self.completed(query)) as run:
            self.assertEqual(fresh_ticket.read_ap_nonce("/tools/irecovery"), self.NONCE)
            self.assertEqual(fresh_ticket.read_sep_nonce("/tools/irecovery"), self.SEP_NONCE)
            self.assertEqual(run.call_args[0][0], ["/tools/irecovery", "-q"])

    def test_missing_or_malformed_nonces_fail_closed(self):
        cases = {
            "no line": "CPID: 32784\nECID: 1234567\n",
            "N/A": "NONC: N/A\n",
            "empty": "NONC:\n",
            "odd": f"NONC: {'ab' * 31}a\n",
            "non-hex": f"NONC: {'zz' * 32}\n",
            "too short": f"NONC: {'ab' * 8}\n",
            "too long": f"NONC: {'ab' * 65}\n",
        }
        for case, query in cases.items():
            with (
                self.subTest(case=case),
                patch("fresh_ticket.subprocess.run", return_value=self.completed(query)),
                self.assertRaises(WorkflowError),
            ):
                fresh_ticket.read_ap_nonce("/tools/irecovery")

    def test_a_missing_sep_nonce_is_reported_rather_than_fatal(self):
        for query in ("NONC: " + self.NONCE + "\n", "NONC: " + self.NONCE + "\nSNON: N/A\n"):
            with patch("fresh_ticket.subprocess.run", return_value=self.completed(query)):
                self.assertIsNone(fresh_ticket.read_sep_nonce("/tools/irecovery"))

    def test_a_failed_query_never_repeats_the_device_output(self):
        failure = self.completed("ECID: 1234567\nSRNM: [SERIAL]\n", returncode=1)
        with patch("fresh_ticket.subprocess.run", return_value=failure), self.assertRaises(
            WorkflowError
        ) as raised:
            fresh_ticket.read_ap_nonce("/tools/irecovery")
        message = str(raised.exception)
        self.assertIn("status 1", message)
        self.assertNotIn("1234567", message)
        self.assertNotIn("[SERIAL]", message)

    def test_the_ecid_is_read_as_a_decimal_device_value(self):
        with patch("fresh_ticket.subprocess.run", return_value=self.completed("ECID: 1234567\n")):
            self.assertEqual(fresh_ticket.read_ecid("/tools/irecovery"), self.ECID)
        for query in ("ECID: N/A\n", "ECID: 0\n", "CPID: 32784\n"):
            with (
                patch("fresh_ticket.subprocess.run", return_value=self.completed(query)),
                self.assertRaises(WorkflowError),
            ):
                fresh_ticket.read_ecid("/tools/irecovery")

    def test_a_hexadecimal_ecid_is_accepted(self):
        """`irecovery -q` prints the ECID 0x-prefixed.

        A decimal-only reader rejected every real device, so `fw boot-rd`
        stopped before it minted a ticket. Measured on iPhone11,6 22H390.
        """
        with patch(
            "fresh_ticket.subprocess.run",
            return_value=self.completed("ECID: 0x00121d563e32002e\n"),
        ):
            self.assertEqual(
                fresh_ticket.read_ecid("/tools/irecovery"), 0x00121D563E32002E
            )

    def test_one_query_yields_every_value_a_ticket_needs(self):
        query = (
            "CPID: 32784\nECID: 1234567\n"
            f"NONC: {self.NONCE}\nSNON: {self.SEP_NONCE}\n"
        )
        with patch(
            "fresh_ticket.subprocess.run", return_value=self.completed(query)
        ) as run:
            identity = fresh_ticket.read_device_identity("/tools/irecovery")
        self.assertEqual(
            identity,
            {
                "ap_nonce": self.NONCE,
                "sep_nonce": self.SEP_NONCE,
                "ecid": self.ECID,
            },
        )
        self.assertEqual(run.call_count, 1)

    # --- request ----------------------------------------------------------

    def test_request_carries_the_identity_and_one_global_ticket_flag(self):
        request = fresh_ticket._request_body(
            self.identity(), ecid=self.ECID,
            nonce=bytes.fromhex(self.NONCE), sep_nonce=None,
        )
        self.assertIs(request["@ApImg4Ticket"], True)
        self.assertEqual(request["@HostPlatformInfo"], "mac")
        self.assertEqual(request["@VersionInfo"], "libauthinstall-1104.0.9")
        self.assertEqual(len(str(request["@UUID"])), 36)
        self.assertEqual(request["ApECID"], self.ECID)
        self.assertEqual(request["ApNonce"], bytes.fromhex(self.NONCE))
        self.assertEqual(request["ApChipID"], 0x8020)
        self.assertEqual(request["ApBoardID"], 0x1A)
        # libtatsu only reads ApSupportsImg4 from its parameters as the IMG4
        # include-switch (src/tss.c:484, :766); tss_request_add_common_tags and
        # tss_request_add_ap_img4_tags never copy it into the request, and
        # idevicerestore.c:2439 sets it on its own parameter dict.
        self.assertNotIn("ApSupportsImg4", request)
        self.assertEqual(request["UniqueBuildID"], b"\x11" * 20)
        self.assertNotIn("SepNonce", request)
        self.assertNotIn("Manifest", request)
        self.assertNotIn("ApIm4P", request)
        # Each component is a top-level entry with `Info` removed.
        self.assertEqual(request["iBSS"]["Digest"], b"\x01" * 20)
        self.assertNotIn("Info", request["iBSS"])
        self.assertIs(request["iBSS"]["EPRO"], True)
        self.assertIs(request["iBSS"]["ESEC"], True)
        # A RestoreRequestRules entry takes the rule result, not the default.
        self.assertIs(request["RestoreKernelCache"]["EPRO"], True)
        self.assertIs(request["RestoreKernelCache"]["ESEC"], False)
        for skipped in ("BasebandFirmware", "Diags", "Untrusted"):
            self.assertNotIn(skipped, request)

    def test_sep_nonce_is_sent_only_when_the_device_reports_one(self):
        request = fresh_ticket._request_body(
            self.identity(), ecid=self.ECID,
            nonce=bytes.fromhex(self.NONCE), sep_nonce=bytes.fromhex(self.SEP_NONCE),
        )
        self.assertEqual(request["SepNonce"], bytes.fromhex(self.SEP_NONCE))
        self.assertNotIn("ApSepNonce", request)

    def test_request_key_set_matches_the_reference_client(self):
        request = fresh_ticket._request_body(
            self.legacy_identity(), ecid=self.ECID,
            nonce=bytes.fromhex(self.NONCE), sep_nonce=bytes.fromhex(self.SEP_NONCE),
        )
        self.assertEqual(
            set(self.WIRE_IDENTITY_KEYS), set(fresh_ticket.WIRE_IDENTITY_KEYS)
        )
        self.assertEqual(request["@VersionInfo"], "libauthinstall-1104.0.9")
        # Nothing outside the reference allow-list reaches the body. The four
        # conditional keys are SepNonce (:375, only when the device reports a
        # SEP nonce), PermitNeRDPivot (:379, from NeRDEpoch, :284-285), UID_MODE
        # (:381-386) and Ap,SikaFuse (:388-394); component entries are the rest.
        self.assertEqual(
            set(request) - set(self.components),
            set(self.BASE_KEYS) | set(self.WIRE_IDENTITY_KEYS)
            | {"PermitNeRDPivot", "UID_MODE", "Ap,SikaFuse", "SepNonce"},
        )
        for key in self.WIRE_IDENTITY_KEYS:
            self.assertIn(key, request)
        # The baseband, vinyl, cryptex, Timer and USB keys the leak came from.
        for key in (
            "eUICC,ChipID", "BbChipID", "Cryptex1,ChipID", "Timer,BoardID,1",
            "USBPortController1,ChipID", "Rap,BoardID",
        ):
            self.assertNotIn(key, request)

    def test_posted_body_carries_no_parameters_only_euicc_key(self):
        import tss_proxy

        posted: list[bytes] = []

        def fake_post(proxy_url, body):
            posted.append(body)
            return self.tss_response(self.im4m(bytes.fromhex(self.NONCE)))

        with patch("fresh_ticket._post", side_effect=fake_post):
            fresh_ticket.request_ticket(
                self.context, proxy_url="http://127.0.0.1:5000",
                build_identity=self.legacy_identity(),
                identity={
                    "ap_nonce": self.NONCE, "sep_nonce": self.SEP_NONCE,
                    "ecid": self.ECID,
                },
            )
        # eUICC,ChipID is parameters-only (src/tss.c:190-334), so the body now
        # lacks it and the proxy's eUICC injector (scripts/tss_proxy.py:53-56,
        # which returns the body unchanged when the key is already present)
        # would act on it if a caller ever enabled the retry. boot-rd does not:
        # device_boot.py:352 passes euicc_retry=False.
        body = posted[0]
        self.assertNotIn(b"eUICC,ChipID", body)
        retried = tss_proxy.inject_euicc(body)
        self.assertNotEqual(retried, body)
        self.assertIn(b"eUICC,ChipID", retried)

    def test_request_ticket_publishes_only_the_asserted_ticket(self):
        restore_record = self.work / "apticket.im4m"
        restore_record.write_bytes(b"restore-record")
        boot_record = self.work / "boot/apticket.im4m"
        boot_record.parent.mkdir()
        boot_record.write_bytes(b"normal-record")
        ticket = self.im4m(bytes.fromhex(self.NONCE))
        with patch("fresh_ticket._post", return_value=self.tss_response(ticket)):
            minted = fresh_ticket.request_ticket(
                self.context, ap_nonce=self.NONCE, sep_nonce=None,
                proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(), ecid=self.ECID,
            )
        self.assertEqual(minted, ticket)
        self.assertEqual((self.work / "boot-rd/apticket.im4m").read_bytes(), ticket)
        metadata = json.loads((self.work / "boot-rd/apticket.json").read_text())
        self.assertEqual(metadata["source"], "apple-tss-fresh")
        self.assertEqual(metadata["profileID"], "fixture-profile")
        self.assertEqual(metadata["mode"], "restore")
        self.assertNotIn("apNonce", metadata)
        self.assertNotIn("ecid", metadata)
        # restore-cfw's and normal boot's provenance records are never touched.
        self.assertEqual(restore_record.read_bytes(), b"restore-record")
        self.assertEqual(boot_record.read_bytes(), b"normal-record")

    def test_request_ticket_normal_mode_publishes_under_boot_without_disturbing_restore(self):
        restore_record = self.work / "apticket.im4m"
        restore_record.write_bytes(b"restore-record")
        rd_record = self.work / "boot-rd/apticket.im4m"
        rd_record.parent.mkdir()
        rd_record.write_bytes(b"boot-rd-record")
        ticket = self.im4m(bytes.fromhex(self.NONCE))
        with patch("fresh_ticket._post", return_value=self.tss_response(ticket)):
            minted = fresh_ticket.request_ticket(
                self.context, ap_nonce=self.NONCE, sep_nonce=None,
                proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(), ecid=self.ECID,
                mode="normal",
            )
        self.assertEqual(minted, ticket)
        self.assertEqual((self.work / "boot/apticket.im4m").read_bytes(), ticket)
        metadata = json.loads((self.work / "boot/apticket.json").read_text())
        self.assertEqual(metadata["source"], "apple-tss-fresh")
        self.assertEqual(metadata["profileID"], "fixture-profile")
        self.assertEqual(metadata["mode"], "normal")
        self.assertNotIn("apNonce", metadata)
        self.assertNotIn("ecid", metadata)
        self.assertEqual(restore_record.read_bytes(), b"restore-record")
        self.assertEqual(rd_record.read_bytes(), b"boot-rd-record")

    def test_request_ticket_rejects_unknown_mode(self):
        with (
            patch("fresh_ticket._post") as post,
            self.assertRaisesRegex(WorkflowError, "unsupported ticket signing mode"),
        ):
            fresh_ticket.request_ticket(
                self.context, ap_nonce=self.NONCE, sep_nonce=None,
                proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(), ecid=self.ECID,
                mode="invalid",
            )
        post.assert_not_called()

    def test_request_ticket_refuses_a_ticket_for_another_nonce(self):
        restore_record = self.work / "apticket.im4m"
        restore_record.write_bytes(b"restore-record")
        ticket = self.im4m(b"\x99" * 32)
        with (
            patch("fresh_ticket._post", return_value=self.tss_response(ticket)),
            self.assertRaises(WorkflowError) as raised,
        ):
            fresh_ticket.request_ticket(
                self.context, ap_nonce=self.NONCE, sep_nonce=None,
                proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(), ecid=self.ECID,
            )
        self.assertIn("nonce", str(raised.exception).lower())
        self.assertEqual(restore_record.read_bytes(), b"restore-record")
        self.assertFalse((self.work / "boot-rd").exists())

    def test_request_ticket_fails_closed_on_a_tss_refusal(self):
        responses = {
            "status 94": b"STATUS=94&MESSAGE=An internal error occurred.",
            "status 168": b"STATUS=168&MESSAGE=An internal error occurred.",
            "no ticket": self.tss_response(None),
            "not a manifest": self.tss_response(b"\x30\x06\x16\x04NOPE"),
        }
        for case, response in responses.items():
            with (
                self.subTest(case=case),
                patch("fresh_ticket._post", return_value=response),
                self.assertRaises(WorkflowError),
            ):
                fresh_ticket.request_ticket(
                    self.context, ap_nonce=self.NONCE, sep_nonce=None,
                    proxy_url="http://127.0.0.1:5000",
                    build_identity=self.identity(), ecid=self.ECID,
                )
            self.assertFalse((self.work / "boot-rd").exists())

    def test_a_device_identity_removes_the_extra_query(self):
        ticket = self.im4m(bytes.fromhex(self.NONCE))
        identity = {
            "ap_nonce": self.NONCE,
            "sep_nonce": self.SEP_NONCE,
            "ecid": self.ECID,
        }
        posted: list[dict] = []

        def fake_post(proxy_url, body):
            posted.append(plistlib.loads(body))
            return self.tss_response(ticket)

        with (
            patch("fresh_ticket._post", side_effect=fake_post),
            patch("fresh_ticket.subprocess.run") as run,
        ):
            minted = fresh_ticket.request_ticket(
                self.context, proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(), identity=identity,
            )
        self.assertEqual(minted, ticket)
        run.assert_not_called()
        self.assertEqual(posted[0]["ApECID"], self.ECID)
        self.assertEqual(posted[0]["ApNonce"], bytes.fromhex(self.NONCE))
        self.assertEqual(posted[0]["SepNonce"], bytes.fromhex(self.SEP_NONCE))

    def test_a_device_still_enumerating_is_queried_again(self):
        # boot-rd sends the raw iBSS and queries three seconds later; the
        # phone can come back as recovery after that, so a non-zero status
        # must not end the boot.
        descriptor = (
            f"NONC: {self.NONCE}\n"
            f"SNON: {self.SEP_NONCE}\n"
            f"ECID: {self.ECID}\n"
        )
        attempts = [
            subprocess.CompletedProcess([], 255, "", ""),
            subprocess.CompletedProcess([], 255, "", ""),
            subprocess.CompletedProcess([], 0, descriptor, ""),
        ]
        with (
            patch("fresh_ticket.subprocess.run", side_effect=attempts) as run,
            patch("fresh_ticket.time.sleep"),
        ):
            identity = fresh_ticket.read_device_identity(
                "/custom/irecovery", wait_seconds=fresh_ticket.QUERY_WAIT_SECONDS
            )
        self.assertEqual(run.call_count, 3)
        self.assertEqual(identity["ap_nonce"], self.NONCE)
        self.assertEqual(identity["sep_nonce"], self.SEP_NONCE)
        self.assertEqual(identity["ecid"], self.ECID)

    def test_a_missing_device_still_fails_after_the_wait(self):
        with (
            patch(
                "fresh_ticket.subprocess.run",
                return_value=subprocess.CompletedProcess([], 255, "", ""),
            ) as run,
            patch("fresh_ticket.time.sleep"),
            patch("fresh_ticket.time.monotonic", side_effect=[0.0, 0.0, 200.0]),
            self.assertRaises(WorkflowError),
        ):
            fresh_ticket.read_device_identity(
                "/custom/irecovery", wait_seconds=fresh_ticket.QUERY_WAIT_SECONDS
            )
        self.assertEqual(run.call_count, 2)

    def test_read_ap_nonce_forwards_wait_seconds_for_post_ibec_reenumeration(self):
        descriptor = (
            f"NONC: {self.NONCE}\n"
            f"SNON: {self.SEP_NONCE}\n"
            f"ECID: {self.ECID}\n"
        )
        attempts = [
            subprocess.CompletedProcess([], 255, "", ""),
            subprocess.CompletedProcess([], 0, descriptor, ""),
        ]
        with (
            patch("fresh_ticket.subprocess.run", side_effect=attempts) as run,
            patch("fresh_ticket.time.sleep"),
        ):
            nonce = fresh_ticket.read_ap_nonce(
                "/custom/irecovery", wait_seconds=fresh_ticket.QUERY_WAIT_SECONDS
            )
        self.assertEqual(run.call_count, 2)
        self.assertEqual(nonce, self.NONCE)

    def test_integer_wire_identity_keys_are_parsed_from_hex_strings(self):
        # Real Apple BuildManifest.plist files (including 22H390) encode
        # ApSecurityDomain as "0x01" (str), while libtatsu writes PLIST_UINT.
        identity = self.identity()
        identity["ApSecurityDomain"] = "0x01"
        identity["Ap,OSEnvironment"] = "0x2"
        identity["NeRDEpoch"] = "0x3"

        body = fresh_ticket._request_body(
            identity, ecid=self.ECID,
            nonce=bytes.fromhex(self.NONCE), sep_nonce=None,
        )
        self.assertIs(type(body["ApSecurityDomain"]), int)
        self.assertEqual(body["ApSecurityDomain"], 1)
        self.assertIs(type(body["Ap,OSEnvironment"]), int)
        self.assertEqual(body["Ap,OSEnvironment"], 2)
        self.assertIs(type(body["NeRDEpoch"]), int)
        self.assertEqual(body["NeRDEpoch"], 3)

        bad = self.identity()
        bad["ApSecurityDomain"] = "not-a-number"
        with self.assertRaisesRegex(WorkflowError, "ApSecurityDomain"):
            fresh_ticket._request_body(
                bad, ecid=self.ECID,
                nonce=bytes.fromhex(self.NONCE), sep_nonce=None,
            )

    def test_request_ticket_needs_an_ecid_and_a_usable_nonce(self):
        with self.assertRaises(WorkflowError):
            fresh_ticket.request_ticket(
                self.context, ap_nonce="zz", sep_nonce=None,
                proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(), ecid=self.ECID,
            )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("fresh_ticket.runnable_tool", return_value=None),
            self.assertRaises(WorkflowError) as raised,
        ):
            fresh_ticket.request_ticket(
                self.context, ap_nonce=self.NONCE, sep_nonce=None,
                proxy_url="http://127.0.0.1:5000",
                build_identity=self.identity(),
            )
        self.assertIn("ECID", str(raised.exception))

    def test_http_failures_from_the_proxy_are_reported_without_the_body(self):
        from email.message import Message
        from urllib.error import HTTPError

        error = HTTPError(
            "http://127.0.0.1:5000/TSS/controller?action=2", 500, "boom",
            Message(), io.BytesIO(b""),
        )
        with patch("urllib.request.urlopen", side_effect=error), self.assertRaises(
            WorkflowError
        ) as raised:
            fresh_ticket._post("http://127.0.0.1:5000", b"<plist/>")
        self.assertIn("HTTP 500", str(raised.exception))
        with self.assertRaises(WorkflowError):
            fresh_ticket._post("https://gs.apple.com", b"<plist/>")

    # --- identity ---------------------------------------------------------

    def test_identity_is_selected_by_its_component_map(self):
        research_paths = dict(self.components, iBSS="Firmware/dfu/iBSS.research.im4p")
        self.write_manifest(
            self.identity(baseboard="Research", paths=research_paths),
            self.identity(baseboard="Erase Install (IPSW)"),
        )
        selected = fresh_ticket.build_identity_from_manifest(self.context)
        self.assertEqual(selected["Info"]["Variant"], "Erase Install (IPSW)")

    def test_an_ambiguous_or_missing_identity_is_an_error(self):
        self.write_manifest(
            self.identity(baseboard="Erase Install (IPSW)"),
            self.identity(baseboard="Erase Install (IPSW)"),
        )
        with self.assertRaisesRegex(WorkflowError, "found 2"):
            fresh_ticket.build_identity_from_manifest(self.context)
        self.write_manifest(self.identity())
        other_board = Context(
            profile_id=self.context.profile_id, work=self.work, source=self.source,
            cfw=self.context.cfw, components=dict(self.components),
            liter8=self.liter8, resources=SCRIPTS.parent,
            tss=dict(self.context.tss, boardID=0x2C),
        )
        with self.assertRaisesRegex(WorkflowError, "found 0"):
            fresh_ticket.build_identity_from_manifest(other_board)

    def test_a_context_without_a_tss_identity_is_refused(self):
        self.write_manifest(self.identity())
        context = Context(
            profile_id=self.context.profile_id, work=self.work, source=self.source,
            cfw=self.context.cfw, components=dict(self.components),
            liter8=self.liter8, resources=SCRIPTS.parent,
        )
        with self.assertRaisesRegex(WorkflowError, "TSS identity"):
            fresh_ticket.build_identity_from_manifest(context)

    # --- proxy ------------------------------------------------------------

    def test_restore_still_uses_the_shared_proxy_lifecycle(self):
        import restore_cfw
        self.assertIs(restore_cfw.managed_tss_proxy, fresh_ticket.managed_tss_proxy)

    def test_the_signing_path_can_disable_the_euicc_retry(self):
        FakeProxy.instances = []
        with (
            patch("fresh_ticket.subprocess.Popen", side_effect=FakeProxy),
            redirect_stdout(io.StringIO()),
            fresh_ticket.managed_tss_proxy(self.context, euicc_retry=False) as url,
        ):
            self.assertEqual(url, "http://127.0.0.1:60001")
            self.assertTrue((self.work / "tss-proxy.pid").is_file())
        command = FakeProxy.instances[0].command
        self.assertIn("--no-euicc-retry", command)
        # A publishing proxy would clobber restore-cfw's record with an
        # unasserted ticket, so the signing-only path must not publish.
        self.assertNotIn("--ticket-directory", command)
        self.assertFalse((self.work / "tss-proxy.pid").exists())

    def test_the_proxy_publishes_only_when_asked(self):
        FakeProxy.instances = []
        with (
            patch("fresh_ticket.subprocess.Popen", side_effect=FakeProxy),
            redirect_stdout(io.StringIO()),
            fresh_ticket.managed_tss_proxy(self.context, publish=True),
        ):
            pass
        self.assertIn("--ticket-directory", FakeProxy.instances[0].command)

        FakeProxy.instances = []
        with (
            patch("fresh_ticket.subprocess.Popen", side_effect=FakeProxy),
            redirect_stdout(io.StringIO()),
            fresh_ticket.managed_tss_proxy(self.context, publish=False),
        ):
            pass
        self.assertNotIn("--ticket-directory", FakeProxy.instances[0].command)

    def test_the_restore_path_keeps_its_default_proxy_arguments(self):
        FakeProxy.instances = []
        with (
            patch("fresh_ticket.subprocess.Popen", side_effect=FakeProxy),
            redirect_stdout(io.StringIO()),
            fresh_ticket.managed_tss_proxy(self.context),
        ):
            pass
        command = FakeProxy.instances[0].command
        self.assertNotIn("--no-euicc-retry", command)
        self.assertIn("--ticket-directory", command)

    def test_the_proxy_does_not_inject_euicc_fields_when_the_retry_is_off(self):
        import threading

        import tss_proxy

        for euicc_retry, expected_calls in ((False, 1), (True, 2)):
            with self.subTest(euicc_retry=euicc_retry):
                server = tss_proxy.TSSProxyServer(("127.0.0.1", 0), tss_proxy.TSSProxyHandler)
                server.euicc_retry = euicc_retry
                server.ticket_directory = None
                server.profile_id = "fixture-profile"
                thread = threading.Thread(
                    target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                )
                thread.start()
                port = server.server_address[1]
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/TSS/controller?action=2",
                    data=plistlib.dumps({"ApNonce": b"\x01" * 32}),
                    method="POST",
                )
                refusal = b"STATUS=168&MESSAGE=An internal error occurred."
                try:
                    with (
                        patch.object(
                            tss_proxy.TSSProxyHandler, "forward", return_value=refusal
                        ) as forward,
                        redirect_stdout(io.StringIO()),
                        urllib.request.urlopen(request) as response,  # noqa: S310 - loopback
                    ):
                        self.assertIn(b"STATUS=168", response.read())
                    self.assertEqual(forward.call_count, expected_calls)
                    for call in forward.call_args_list[1:]:
                        self.assertIn(b"eUICC,ChipID", call[0][0])
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5)

    def test_ticket_nonce_walk_rejects_a_manifest_without_bnch(self):
        self.assertEqual(
            fresh_ticket.ticket_nonces(self.im4m(bytes.fromhex(self.NONCE))),
            [bytes.fromhex(self.NONCE)],
        )
        with self.assertRaisesRegex(WorkflowError, "no BNCH"):
            fresh_ticket.assert_ticket_nonce(self.im4m(None), self.NONCE)


def _load_userspace_reboot_test_base():
    import importlib.util

    path = Path(__file__).resolve().with_name("userspace-reboot-tests.py")
    spec = importlib.util.spec_from_file_location("_userspace_reboot_tests", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.UserspaceRebootTests


class UserspaceRebootTests(_load_userspace_reboot_test_base()):
    """Mocked-SSH workflow tests for scripts/device_userspace_reboot.py."""


class BugfixProvisionAndFinalizeTests(unittest.TestCase):
    """Regression and behavioral tests for l8lsrebuild, l8persona, 03sandbox.conf,
    wifi/keychain isolation, jbtools/dylib SHA-256 checks, and ls -ln [.+@] handling."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="l8-bugfix-wf-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_l8lsrebuild_wired_into_fetch_provision_and_finalize(self):
        fetcher = (DEVICE / "fetch_payloads.sh").read_text(encoding="utf-8")
        provisioner = (DEVICE / "sshrd_provision.sh").read_text(encoding="utf-8")
        finalizer = (DEVICE / "finalize.sh").read_text(encoding="utf-8")

        self.assertIn("( cd lsrebuildfix && ./build.sh )", fetcher)
        self.assertIn("lsrebuildfix/l8lsrebuild", fetcher)
        self.assertIn("$OUT/tweaks/TweakInject/l8lsrebuild.dylib", fetcher)

        tweak_sets = re.findall(r'TWEAK_SET="(.*?)"', provisioner, re.S)
        self.assertGreaterEqual(len(tweak_sets), 2)
        all_tweak_sets = "\n".join(tweak_sets)
        self.assertIn(
            "payload/tweaks/TweakInject/l8lsrebuild.dylib:/mnt2/jb/usr/lib/TweakInject/l8lsrebuild.dylib:0755:-",
            all_tweak_sets,
        )
        self.assertIn(
            "payload/tweaks/TweakInject/l8lsrebuild.plist:/mnt2/jb/usr/lib/TweakInject/l8lsrebuild.plist:0644:-",
            all_tweak_sets,
        )
        self.assertIn(
            "$PAYLOAD_DIR/tweaks/TweakInject/l8lsrebuild.dylib:$JBROOT/usr/lib/TweakInject/l8lsrebuild.dylib:0755:-",
            all_tweak_sets,
        )
        self.assertIn(
            "$PAYLOAD_DIR/tweaks/TweakInject/l8lsrebuild.plist:$JBROOT/usr/lib/TweakInject/l8lsrebuild.plist:0644:-",
            all_tweak_sets,
        )
        self.assertIn("payload/tweaks/TweakInject/l8lsrebuild.dylib", provisioner)
        markers_fn = re.search(
            r"^set_aside_tweak_markers\(\) \{\n(.*?)^\}", provisioner, re.M | re.S
        )
        self.assertIsNotNone(markers_fn)
        assert markers_fn is not None
        self.assertIn(".liter8-lsrebuild", markers_fn.group(1))
        self.assertIn(
            'note "l8lsrebuild first boot" "$(tweak_marker "$V_JBROOT/.liter8-lsrebuild")"',
            provisioner,
        )

        # In finalize.sh, l8persona + l8lsrebuild checks/arming and daemon restart
        # must live outside `if (( WITH_SEP ))` so both SEP and SEP-less boots get them.
        sep_block = finalizer.split("if (( WITH_SEP )); then", 1)[1].split("\nfi\n", 1)[0]
        self.assertNotIn("l8lsrebuild", sep_block)
        self.assertNotIn(".liter8-persona", sep_block)
        self.assertNotIn(".liter8-lsrebuild", sep_block)
        self.assertIn("$JBROOT/usr/lib/TweakInject/l8persona.dylib", finalizer)
        self.assertIn("$JBROOT/usr/lib/TweakInject/l8persona.plist", finalizer)
        self.assertIn("$JBROOT/usr/lib/TweakInject/l8lsrebuild.dylib", finalizer)
        self.assertIn("$JBROOT/usr/lib/TweakInject/l8lsrebuild.plist", finalizer)
        self.assertIn("/private/var/jb/.liter8-persona", finalizer)
        self.assertIn("/private/var/jb/.liter8-lsrebuild", finalizer)
        self.assertIn("$JBROOT/.liter8-persona", finalizer)
        self.assertIn("$JBROOT/.liter8-lsrebuild", finalizer)
        self.assertIn("killall' -9 installd installcoordinationd appstored 2>/dev/null || true", finalizer)

    def test_l8files_wired_into_fetch_provision_and_finalize(self):
        fetcher = (DEVICE / "fetch_payloads.sh").read_text(encoding="utf-8")
        provisioner = (DEVICE / "sshrd_provision.sh").read_text(encoding="utf-8")
        finalizer = (DEVICE / "finalize.sh").read_text(encoding="utf-8")

        self.assertIn("( cd filesfix && ./build.sh )", fetcher)
        self.assertIn("filesfix/l8files", fetcher)
        self.assertIn("$OUT/tweaks/TweakInject/l8files.dylib", fetcher)

        tweak_sets = re.findall(r'TWEAK_SET="(.*?)"', provisioner, re.S)
        self.assertGreaterEqual(len(tweak_sets), 2)
        all_tweak_sets = "\n".join(tweak_sets)
        self.assertIn(
            "payload/tweaks/TweakInject/l8files.dylib:/mnt2/jb/usr/lib/TweakInject/l8files.dylib:0755:-",
            all_tweak_sets,
        )
        self.assertIn(
            "payload/tweaks/TweakInject/l8files.plist:/mnt2/jb/usr/lib/TweakInject/l8files.plist:0644:-",
            all_tweak_sets,
        )
        self.assertIn(
            "$PAYLOAD_DIR/tweaks/TweakInject/l8files.dylib:$JBROOT/usr/lib/TweakInject/l8files.dylib:0755:-",
            all_tweak_sets,
        )
        self.assertIn(
            "$PAYLOAD_DIR/tweaks/TweakInject/l8files.plist:$JBROOT/usr/lib/TweakInject/l8files.plist:0644:-",
            all_tweak_sets,
        )
        markers_fn = re.search(
            r"^set_aside_tweak_markers\(\) \{\n(.*?)^\}", provisioner, re.M | re.S
        )
        self.assertIsNotNone(markers_fn)
        assert markers_fn is not None
        self.assertIn(".liter8-files", markers_fn.group(1))
        self.assertIn(
            'note "l8files first boot" "$(tweak_marker "$V_JBROOT/.liter8-files")"',
            provisioner,
        )

        sep_block = finalizer.split("if (( WITH_SEP )); then", 1)[1].split("\nfi\n", 1)[0]
        self.assertNotIn("l8files", sep_block)
        self.assertNotIn(".liter8-files", sep_block)
        self.assertIn("$JBROOT/usr/lib/TweakInject/l8files.dylib", finalizer)
        self.assertIn("$JBROOT/usr/lib/TweakInject/l8files.plist", finalizer)
        self.assertIn("/private/var/jb/.liter8-files", finalizer)
        self.assertIn("$JBROOT/.liter8-files", finalizer)
        self.assertIn("killall' -9 fileproviderd bird ", finalizer)
        self.assertIn("killall' -9 iconservicesagent 2>/dev/null || true", finalizer)

    def test_no_missing_at_suffix_in_ls_ln_stripping(self):
        for rel in ("finalize.sh", "sshrd_provision.sh", "install_bootstrap.sh"):
            text = (DEVICE / rel).read_text(encoding="utf-8")
            classes = re.findall(r"\[[^\[\]]*\.\+[^\[\]]*\]", text)
            self.assertTrue(classes, f"expected [.+@] pattern in {rel}")
            for item in classes:
                self.assertEqual(
                    item,
                    "[.+@]",
                    f"stale ls -ln suffix class {item!r} in {rel}; expected '[.+@]'",
                )
        for shell in ("/bin/sh", "/bin/zsh"):
            for mode in ("-rw-r--r--", "-rw-r--r--@", "-rw-r--r--.", "-rw-r--r--+"):
                res = subprocess.run(
                    [shell, "-c", f'm="{mode}"; printf "%s" "${{m%[.+@]}}"'],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(res.stdout, "-rw-r--r--", f"{shell} failed for {mode}")

    @staticmethod
    def _write_exec(path: Path, body: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)

    def _prepare_finalize_sandbox(
        self, *, lhook_enabled: bool = True, xattr_at: bool = False, install_tweaks: bool = True
    ):
        base = Path(tempfile.mkdtemp(dir=self.root))
        dev = base / "finalize-dev"
        bin_dir = base / "finalize-bin"
        work_dev = base / "finalize-scripts"
        log_file = base / "finalize-cmds.log"
        bin_dir.mkdir(parents=True, exist_ok=True)
        work_dev.mkdir(parents=True, exist_ok=True)
        log_file.write_text("", encoding="utf-8")

        for d in (
            dev / "private/var/jb/usr/lib/TweakInject",
            dev / "private/var/jb/usr/bin",
            dev / "private/var/jb/bin",
            dev / "private/var/jb/etc",
            dev / "private/var/jb/usr/libexec/liter8",
            dev / "private/var/jb/etc/dpkg/dpkg.cfg.d",
            dev / "private/var/dropbear",
            dev / "private/var/mobile",
            dev / "private/var/tmp",
            dev / "usr/local/bin",
        ):
            d.mkdir(parents=True, exist_ok=True)

        # Copy finalize.sh and its local resource dependencies.
        shutil.copy2(DEVICE / "finalize.sh", work_dev / "finalize.sh")
        (work_dev / "finalize.sh").chmod(0o755)
        shutil.copy2(DEVICE / "ellekit.pin", work_dev / "ellekit.pin")
        (work_dev / "common").mkdir(parents=True, exist_ok=True)
        shutil.copy2(DEVICE / "common/jbroot.sh", work_dev / "common/jbroot.sh")
        shutil.copytree(DEVICE / "tweaksign", work_dev / "tweaksign")
        (work_dev / "reboot").mkdir(parents=True, exist_ok=True)
        shutil.copy2(DEVICE / "reboot/l8reboot-wrapper.sh", work_dev / "reboot/l8reboot-wrapper.sh")
        self._write_exec(work_dev / "setup_shell.sh", "#!/bin/sh\nexit 0\n")
        self._write_exec(work_dev / "askpass-sshpass", '#!/bin/sh\nshift 2\nexec "$@"\n')

        # Populate required device state.
        for key in ("rsa", "ecdsa", "dss"):
            (dev / f"private/var/dropbear/dropbear_{key}_host_key").write_bytes(b"hostkey")
        self._write_exec(dev / "private/var/jb/bin/sh", "#!/bin/sh\nexec /bin/sh \"$@\"\n")
        self._write_exec(dev / "private/var/jb/usr/bin/zsh", "#!/bin/sh\nexit 0\n")
        (dev / "private/var/jb/etc/pwd.db").write_bytes(b"pwd")
        (dev / "private/var/jb/etc/spwd.db").write_bytes(b"spwd")
        mock_hash = "$6$mocksalt$mockhashvalue/0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef"
        (dev / "private/var/jb/etc/master.passwd").write_text(
            f"root:{mock_hash}:0:0::0:0:root:/var/root:/var/jb/usr/bin/zsh\n"
            f"mobile:{mock_hash}:501:501::0:0:mobile:/var/mobile:/var/jb/usr/bin/zsh\n",
            encoding="utf-8",
        )
        (dev / "private/var/jb/.liter8-system-apps-registered").write_bytes(b"")
        (dev / "private/var/mobile/jbboot.log").write_text(
            "persona 99 created\nicon read token ready\n", encoding="utf-8"
        )
        (dev / "private/var/tmp/sbext.token").write_bytes(b"tok")
        self._write_exec(dev / "usr/local/bin/l8boot", "#!/bin/sh\nexit 0\n")
        self._write_exec(
            dev / "private/var/jb/usr/bin/lhookctl",
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            f"  status) echo \"{'enabled' if lhook_enabled else 'disabled'} for this boot\" ;;\n"
            "  enable) exit 0 ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
        )
        self._write_exec(
            dev / "private/var/jb/usr/bin/l8sepbag",
            "#!/bin/sh\nmkdir -p \"$(dirname \"$1\")\"; printf 'bag' > \"$1\"; exit 0\n",
        )

        # Install tweaksign hook + l8reboot wrapper to pre-installed valid state.
        ts_dst = dev / "private/var/jb/usr/libexec/liter8/tweaksign"
        ts_dst.write_bytes((DEVICE / "tweaksign/tweaksign.sh").read_bytes())
        ts_dst.chmod(0o755)
        cfg_dst = dev / "private/var/jb/etc/dpkg/dpkg.cfg.d/liter8-tweaksign"
        cfg_dst.write_bytes((DEVICE / "tweaksign/liter8-tweaksign.cfg").read_bytes())
        cfg_dst.chmod(0o644)
        l8r_dst = dev / "private/var/jb/usr/bin/l8reboot"
        l8r_dst.write_bytes((DEVICE / "reboot/l8reboot-wrapper.sh").read_bytes())
        l8r_dst.chmod(0o755)

        # Install l8persona, l8files, l8lsrebuild, and --with-sep TweakInject files.
        if install_tweaks:
            for name in (
                "l8persona.dylib",
                "l8persona.plist",
                "l8files.dylib",
                "l8files.plist",
                "l8lsrebuild.dylib",
                "l8lsrebuild.plist",
                "l8ctkd.dylib",
                "l8ctkd.plist",
                "l8act.dylib",
                "l8act.plist",
                "l8icloud.dylib",
                "l8icloud.plist",
                "l8cdp.dylib",
                "l8cdp.plist",
            ):
                p = dev / "private/var/jb/usr/lib/TweakInject" / name
                p.write_bytes(f"payload:{name}".encode())
                p.chmod(0o755 if name.endswith(".dylib") else 0o644)
        self._write_exec(dev / "private/var/jb/usr/bin/l8sepbag", "#!/bin/sh\nprintf 'bag' > \"$1\"\n")

        # Fake host/device utilities (also placed in /var/jb/usr/bin so $RPATH picks them up).
        jb_bin = dev / "private/var/jb/usr/bin"
        self._write_exec(
            bin_dir / "mount",
            "#!/bin/sh\n"
            "echo '/dev/disk1s1 on / (apfs)'\n"
            "echo '/dev/disk1s2 on /private/var (apfs, local, nodev, journaled)'\n",
        )
        self._write_exec(bin_dir / "ps", "#!/bin/sh\necho 'root 42 0.0 0.1 /usr/local/bin/pfwatch'\n")
        for target_dir in (bin_dir, jb_bin):
            self._write_exec(target_dir / "sha256sum", '#!/bin/sh\nexec /usr/bin/shasum -a 256 "$@"\n')
            self._write_exec(target_dir / "chown", "#!/bin/sh\nexit 0\n")
            self._write_exec(target_dir / "apt-get", "#!/bin/sh\nexit 0\n")
            self._write_exec(target_dir / "dpkg-query", "#!/bin/sh\nexit 1\n")
        self._write_exec(
            jb_bin / "killall",
            f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log_file}"\nexit 0\n',
        )
        at_char = "@" if xattr_at else ""
        ls_script = (
            "#!/usr/bin/env python3\n"
            "import subprocess, sys\n"
            "p = subprocess.run(['/bin/ls', *sys.argv[1:]], capture_output=True, text=True)\n"
            "if p.stderr: sys.stderr.write(p.stderr)\n"
            "if p.returncode != 0: sys.exit(p.returncode)\n"
            "if any(a.startswith('-') and 'n' in a[1:] for a in sys.argv[1:]):\n"
            "    out = []\n"
            "    for line in p.stdout.splitlines(keepends=True):\n"
            "        parts = line.split(None, 4)\n"
            "        if len(parts) >= 5 and parts[2].isdigit():\n"
            f"            mode = parts[0].rstrip('.+@') + {at_char!r}\n"
            "            line = f'{mode} {parts[1]} 0 0 {parts[4]}'\n"
            "        out.append(line)\n"
            "    sys.stdout.write(''.join(out))\n"
            "else:\n"
            "    sys.stdout.write(p.stdout)\n"
        )
        self._write_exec(bin_dir / "ls", ls_script)
        self._write_exec(jb_bin / "ls", ls_script)

        # Fast POSIX-sh ssh shim rewriting device paths to `dev`.
        self._write_exec(
            bin_dir / "ssh",
            """#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in
        -o|-p) shift 2 ;;
        *) break ;;
    esac
done
shift
cmd="$*"
translated=$(printf '%s' "$cmd" | /usr/bin/sed \\
    -e "s#:/var/jb/usr/bin/zsh#__KEEP_MASTER_ZSH__#g" \\
    -e "s#/private/var/#__PVAR__#g" \\
    -e "s#/var/jb/#__VJB__/#g" \\
    -e "s#/var/jb#__VJB__#g" \\
    -e "s#__VJB__#__DEV__/private/var/jb#g" \\
    -e "s#__PVAR__#__DEV__/private/var/#g" \\
    -e "s#/var/mobile/#__DEV__/private/var/mobile/#g" \\
    -e "s#/Applications/Sileo.app#__DEV__/Applications/Sileo.app#g" \\
    -e "s#__KEEP_MASTER_ZSH__#:/var/jb/usr/bin/zsh#g" \\
    -e "s#/usr/local/bin/l8boot#__DEV__/usr/local/bin/l8boot#g" \\
    -e "s#/sbin/mount#__BIN__/mount#g" \\
    -e "s#/bin/ps#__BIN__/ps#g" \\
    -e "s#chown 0:0#__BIN__/chown 0:0#g")
PATH="__BIN__:__DEV__/private/var/jb/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
exec /bin/sh -c "$translated"
""".replace("__DEV__", str(dev)).replace("__BIN__", str(bin_dir)),
        )
        return dev, work_dev, bin_dir, log_file

    def _run_finalize(self, work_dev: Path, bin_dir: Path, args: list[str], *, with_sep: bool = False):
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(self.root),
            "TMPDIR": str(self.root),
            "LITER8_WITH_SEP": "1" if with_sep else "0",
            "LITER8_ENABLE_ASSISTIVE_TOUCH": "0",
        }
        return subprocess.run(
            ["/bin/zsh", str(work_dev / "finalize.sh"), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_finalize_persona_lsrebuild_checks_arming_and_daemon_restart_behavior(self):
        # 1. SEP-less --check fails INCOMPLETE when .liter8-persona / .liter8-files / .liter8-lsrebuild are absent.
        dev, work_dev, bin_dir, log_file = self._prepare_finalize_sandbox(lhook_enabled=True)
        res = self._run_finalize(work_dev, bin_dir, ["--check"], with_sep=False)
        self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("INCOMPLETE: /private/var/jb/.liter8-persona is ABSENT", res.stdout)
        self.assertIn("INCOMPLETE: /private/var/jb/.liter8-files is ABSENT", res.stdout)
        self.assertIn("INCOMPLETE: /private/var/jb/.liter8-lsrebuild is ABSENT", res.stdout)

        # 2. Normal SEP-less finalize arms all three markers (0644) and restarts SpringBoard,
        # iconservicesagent, installd/installcoordinationd/appstored, and fileproviderd.
        res = self._run_finalize(work_dev, bin_dir, [], with_sep=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for marker_name in (".liter8-persona", ".liter8-files", ".liter8-lsrebuild"):
            marker = dev / "private/var/jb" / marker_name
            self.assertTrue(marker.is_file() and not marker.is_symlink(), marker_name)
            self.assertEqual(marker.stat().st_mode & 0o777, 0o644)
        kills = log_file.read_text(encoding="utf-8")
        self.assertIn("-9 SpringBoard", kills)
        self.assertIn("-9 iconservicesagent", kills)
        self.assertIn("-9 installd installcoordinationd appstored", kills)
        self.assertIn("-9 fileproviderd", kills)

        # 3. Repeat --check with '@' xattr suffixes in ls -ln passes completely.
        dev_at, work_dev_at, bin_dir_at, _ = self._prepare_finalize_sandbox(lhook_enabled=True, xattr_at=True)
        # Pre-arm markers and autoenable to verify clean --check pass under '@' suffixes.
        for name in (".lhook_autoenable", ".liter8-persona", ".liter8-files", ".liter8-lsrebuild"):
            p = dev_at / "private/var/jb" / name
            p.write_bytes(b"")
            p.chmod(0o644)
        res_at = self._run_finalize(work_dev_at, bin_dir_at, ["--check"], with_sep=False)
        self.assertEqual(res_at.returncode, 0, res_at.stdout + res_at.stderr)
        self.assertIn("post-boot finalization is complete", res_at.stdout)

        # 4. Disabled injection does NOT restart installd/installcoordinationd/appstored or fileproviderd,
        # while SpringBoard and iconservicesagent still restart.
        dev_off, work_off, bin_off, log_off = self._prepare_finalize_sandbox(lhook_enabled=False)
        res_off = self._run_finalize(work_off, bin_off, [], with_sep=False)
        self.assertEqual(res_off.returncode, 0, res_off.stdout + res_off.stderr)
        self.assertIn("injection is disabled for this boot", res_off.stdout)
        off_kills = log_off.read_text(encoding="utf-8")
        self.assertIn("-9 iconservicesagent", off_kills)
        self.assertNotIn("installd installcoordinationd appstored", off_kills)
        self.assertNotIn("fileproviderd", off_kills)

        # 5. Unsafe/corrupt l8lsrebuild.dylib or l8files.dylib fails closed without arming markers.
        for bad_name in ("l8lsrebuild.dylib", "l8files.dylib"):
            dev_bad, work_bad, bin_bad, _ = self._prepare_finalize_sandbox(lhook_enabled=True)
            bad_dylib = dev_bad / "private/var/jb/usr/lib/TweakInject" / bad_name
            bad_dylib.chmod(0o775)  # group-writable
            res_bad_check = self._run_finalize(work_bad, bin_bad, ["--check"], with_sep=False)
            self.assertNotEqual(res_bad_check.returncode, 0)
            self.assertIn("INCOMPLETE: missing or unsafe l8persona/l8files/l8lsrebuild payloads", res_bad_check.stdout)
            res_bad_run = self._run_finalize(work_bad, bin_bad, [], with_sep=False)
            self.assertNotEqual(res_bad_run.returncode, 0)
            self.assertIn("missing or unsafe l8persona/l8files/l8lsrebuild payloads", res_bad_run.stdout)
            self.assertFalse((dev_bad / "private/var/jb/.liter8-persona").exists())
            self.assertFalse((dev_bad / "private/var/jb/.liter8-files").exists())
            self.assertFalse((dev_bad / "private/var/jb/.liter8-lsrebuild").exists())

        # 6. Tweakless provisioning (no tweak stack, SEP-less) skips l8persona/l8files/l8lsrebuild cleanly
        # and does not restart fileproviderd.
        dev_notweak, work_notweak, bin_notweak, log_notweak = self._prepare_finalize_sandbox(
            lhook_enabled=True, install_tweaks=False
        )
        res_notweak = self._run_finalize(work_notweak, bin_notweak, ["--check"], with_sep=False)
        self.assertEqual(res_notweak.returncode, 0, res_notweak.stdout + res_notweak.stderr)
        self.assertIn("tweak stack not installed; skipping l8persona/l8files/l8lsrebuild checks", res_notweak.stdout)
        res_notweak_run = self._run_finalize(work_notweak, bin_notweak, [], with_sep=False)
        self.assertEqual(res_notweak_run.returncode, 0, res_notweak_run.stdout + res_notweak_run.stderr)
        self.assertFalse((dev_notweak / "private/var/jb/.liter8-files").exists())
        self.assertNotIn("fileproviderd", log_notweak.read_text(encoding="utf-8"))

        # 7. --with-sep also arms .liter8-persona/.liter8-files/.liter8-lsrebuild and restarts daemons.
        dev_sep, work_sep, bin_sep, log_sep = self._prepare_finalize_sandbox(lhook_enabled=True)
        res_sep = self._run_finalize(work_sep, bin_sep, [], with_sep=True)
        self.assertEqual(res_sep.returncode, 0, res_sep.stdout + res_sep.stderr)
        self.assertTrue((dev_sep / "private/var/jb/.liter8-persona").is_file())
        self.assertTrue((dev_sep / "private/var/jb/.liter8-files").is_file())
        self.assertTrue((dev_sep / "private/var/jb/.liter8-lsrebuild").is_file())
        sep_kills = log_sep.read_text(encoding="utf-8")
        self.assertIn("-9 installd installcoordinationd appstored", sep_kills)
        self.assertIn("-9 fileproviderd", sep_kills)
        self.assertIn("-9 ctkd mobileactivationd akd accountsd Preferences", sep_kills)

    def test_finalize_setuid_nosuid_and_sudoers_checks_and_repair(self):
        setuid_rels = (
            "usr/bin/sudo",
            "usr/bin/su",
            "usr/bin/passwd",
            "usr/bin/login",
            "usr/bin/chpass",
            "usr/bin/newgrp",
            "usr/bin/quota",
            "usr/sbin/shshd",
        )

        def populate_suid_tree(dev: Path) -> None:
            jb = dev / "private/var/jb"
            (jb / "usr/sbin").mkdir(parents=True, exist_ok=True)
            (jb / "etc/sudoers.d").mkdir(parents=True, exist_ok=True)
            for rel in setuid_rels:
                p = jb / rel
                p.write_bytes(b"suid-bin")
                p.chmod(0o4755)
            gmr = dev / "Applications/Sileo.app/giveMeRoot"
            gmr.parent.mkdir(parents=True, exist_ok=True)
            gmr.write_bytes(b"gmr")
            gmr.chmod(0o4755)
            (jb / "etc/sudoers").write_text("root ALL=(ALL:ALL) ALL\n", encoding="utf-8")
            (jb / "etc/sudoers").chmod(0o440)
            (jb / "etc/sudoers.d").chmod(0o750)
            (jb / "etc/sudoers.d/procursus").write_text("%mobile ALL=(ALL) ALL\n", encoding="utf-8")
            (jb / "etc/sudoers.d/procursus").chmod(0o644)

        # 1. --check fails when /private/var is mounted nosuid or setuid/sudoers perms drift.
        dev, work_dev, bin_dir, _ = self._prepare_finalize_sandbox(lhook_enabled=True)
        populate_suid_tree(dev)
        for name in (".lhook_autoenable", ".liter8-persona", ".liter8-files", ".liter8-lsrebuild"):
            m = dev / "private/var/jb" / name
            m.write_bytes(b"")
            m.chmod(0o644)
        mount_state = dev / "mount_nosuid.flag"
        mount_state.write_text("1", encoding="utf-8")
        self._write_exec(
            bin_dir / "mount",
            f"""#!/bin/sh
echo '/dev/disk1s1 on / (apfs)'
if [ -f "{mount_state}" ]; then
    echo '/dev/disk1s2 on /private/var (apfs, local, nodev, nosuid, journaled)'
else
    echo '/dev/disk1s2 on /private/var (apfs, local, nodev, journaled)'
fi
""",
        )
        l8boot_log = dev / "l8boot_calls.log"
        self._write_exec(
            dev / "usr/local/bin/l8boot",
            f"""#!/bin/sh
printf '%s\\n' "$*" >> "{l8boot_log}"
if [ "$1" = "suid" ]; then
    rm -f "{mount_state}"
fi
exit 0
""",
        )
        # Simulate read-only System volume (/Applications) with stock root:admin (0:80) on giveMeRoot.
        for target_dir in (bin_dir, dev / "private/var/jb/usr/bin"):
            self._write_exec(
                target_dir / "ls",
                "#!/usr/bin/env python3\n"
                "import subprocess, sys\n"
                "p = subprocess.run(['/bin/ls', *sys.argv[1:]], capture_output=True, text=True)\n"
                "if p.stderr: sys.stderr.write(p.stderr)\n"
                "if p.returncode != 0: sys.exit(p.returncode)\n"
                "if any(a.startswith('-') and 'n' in a[1:] for a in sys.argv[1:]):\n"
                "    out = []\n"
                "    for line in p.stdout.splitlines(keepends=True):\n"
                "        parts = line.split(None, 4)\n"
                "        if len(parts) >= 5 and parts[2].isdigit():\n"
                "            gid = '80' if '/Applications/Sileo.app/giveMeRoot' in parts[4] else '0'\n"
                "            line = f'{parts[0]} {parts[1]} 0 {gid} {parts[4]}'\n"
                "        out.append(line)\n"
                "    sys.stdout.write(''.join(out))\n"
                "else:\n"
                "    sys.stdout.write(p.stdout)\n",
            )
            self._write_exec(
                target_dir / "chown",
                "#!/bin/sh\n"
                'for a in "$@"; do case "$a" in */Applications/*) echo "chown: $a: Read-only file system" >&2; exit 1 ;; esac; done\n'
                "exit 0\n",
            )
        # Strip su setuid, shshd setuid, and loosen sudoers + sudoers.d (giveMeRoot stays 04755 0:80 on RO /).
        (dev / "private/var/jb/usr/bin/su").chmod(0o755)
        (dev / "private/var/jb/usr/sbin/shshd").chmod(0o755)
        (dev / "private/var/jb/etc/sudoers").chmod(0o644)
        (dev / "private/var/jb/etc/sudoers.d").chmod(0o777)
        (dev / "private/var/jb/etc/sudoers.d/procursus").chmod(0o666)

        chk_bad = self._run_finalize(work_dev, bin_dir, ["--check"], with_sep=False)
        self.assertNotEqual(chk_bad.returncode, 0, chk_bad.stdout + chk_bad.stderr)
        self.assertIn("PENDING: /private/var is mounted nosuid", chk_bad.stdout)
        self.assertIn("setuid/sudoers permission fault(s):", chk_bad.stdout)
        self.assertFalse(l8boot_log.exists(), "--check must not invoke l8boot suid")

        # 2. Normal mode invokes `l8boot suid` (clearing nosuid), repairs drifted /var/jb perms,
        # and accepts 04755 root:admin (0:80) on read-only /Applications/Sileo.app/giveMeRoot without chown.
        run_fix = self._run_finalize(work_dev, bin_dir, [], with_sep=False)
        self.assertEqual(run_fix.returncode, 0, run_fix.stdout + run_fix.stderr)
        self.assertIn("suid\n", l8boot_log.read_text(encoding="utf-8"))
        self.assertIn("/private/var remounted without nosuid", run_fix.stdout)
        for rel in setuid_rels:
            self.assertEqual((dev / "private/var/jb" / rel).stat().st_mode & 0o4777, 0o4755, rel)
        self.assertEqual((dev / "Applications/Sileo.app/giveMeRoot").stat().st_mode & 0o4777, 0o4755)
        self.assertEqual((dev / "private/var/jb/etc/sudoers").stat().st_mode & 0o777, 0o440)
        self.assertEqual((dev / "private/var/jb/etc/sudoers.d").stat().st_mode & 0o777, 0o750)
        self.assertEqual((dev / "private/var/jb/etc/sudoers.d/procursus").stat().st_mode & 0o777, 0o644)

        chk_ok = self._run_finalize(work_dev, bin_dir, ["--check"], with_sep=False)
        self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)
        self.assertIn("/private/var mounted without nosuid", chk_ok.stdout)

        # 2b. Wrong mode on read-only /Applications/Sileo.app/giveMeRoot fails cleanly without attempting chown.
        (dev / "Applications/Sileo.app/giveMeRoot").chmod(0o755)
        run_ro_bad = self._run_finalize(work_dev, bin_dir, [], with_sep=False)
        self.assertNotEqual(run_ro_bad.returncode, 0, run_ro_bad.stdout + run_ro_bad.stderr)
        self.assertIn("read-only-system-rerun-provision", run_ro_bad.stdout + run_ro_bad.stderr)
        self.assertNotIn("Read-only file system", run_ro_bad.stdout + run_ro_bad.stderr)
        (dev / "Applications/Sileo.app/giveMeRoot").chmod(0o4755)

        # 3. If apfs.kext rejects `l8boot suid` (nosuid persists), finalize warns clearly without aborting.
        self._write_exec(
            dev / "usr/local/bin/l8boot",
            "#!/bin/sh\necho 'l8boot: remount rejected by apfs.kext'\nexit 0\n",
        )
        mount_state.write_text("1", encoding="utf-8")
        run_sticky_nosuid = self._run_finalize(work_dev, bin_dir, [], with_sep=False)
        self.assertEqual(run_sticky_nosuid.returncode, 0, run_sticky_nosuid.stdout + run_sticky_nosuid.stderr)
        self.assertIn("WARNING: /private/var remains mounted nosuid", run_sticky_nosuid.stdout)

        # 4. Symlink at a setuid binary fails closed in both --check and normal mode.
        mount_state.unlink()
        su_bin = dev / "private/var/jb/usr/bin/su"
        su_bin.unlink()
        su_bin.symlink_to("/bin/sh")
        chk_sym = self._run_finalize(work_dev, bin_dir, ["--check"], with_sep=False)
        self.assertNotEqual(chk_sym.returncode, 0)
        self.assertIn("usr/bin/su(symlink)", chk_sym.stdout)
        run_sym = self._run_finalize(work_dev, bin_dir, [], with_sep=False)
        self.assertNotEqual(run_sym.returncode, 0)
        self.assertIn("usr/bin/su(symlink)", run_sym.stdout)

    def test_install_bootstrap_installs_and_checks_03sandbox_conf_and_archives_partial(self):
        work_dir = self.root / "bs-work"
        bin_dir = self.root / "bs-bin"
        mnt2 = self.root / "bs-mnt2"
        chown_log = self.root / "bs-chown.log"
        chown_log.write_text("", encoding="utf-8")
        work_dir.mkdir()
        bin_dir.mkdir()
        jb = mnt2 / "jb"
        for d in (
            jb / "usr/bin",
            jb / "usr/sbin",
            jb / "etc/apt/apt.conf.d",
            jb / "var/cache/apt/archives/partial",
            jb / "var/lib/apt/sileolists/partial",
        ):
            d.mkdir(parents=True, exist_ok=True)
        # Simulate pre-existing tightened 0700 partial directory before repair.
        (jb / "var/cache/apt/archives/partial").chmod(0o700)
        (jb / ".installed_usbl8r").write_bytes(b"")
        (jb / ".procursus_strapped").write_bytes(b"")
        (jb / "prep_bootstrap.sh").write_bytes(b"#!/bin/sh\n")
        self._write_exec(jb / "usr/bin/apt", "#!/bin/sh\nexit 0\n")
        self._write_exec(jb / "usr/bin/dpkg", "#!/bin/sh\nexit 0\n")
        for rel in (
            "usr/bin/sudo",
            "usr/bin/su",
            "usr/bin/passwd",
            "usr/bin/login",
            "usr/bin/chpass",
            "usr/bin/newgrp",
            "usr/bin/quota",
            "usr/sbin/shshd",
        ):
            suid_p = jb / rel
            suid_p.write_bytes(b"suid")
            suid_p.chmod(0o4755)
        (jb / "usr/bin/sh").symlink_to("/bin/sh")
        (jb / "usr/bin/launchctl").write_bytes(b"old-launchctl")

        for fname in ("install_bootstrap.sh", "bootstrap_1900.tar.zst"):
            shutil.copy2(DEVICE / fname, work_dir / fname)
        (work_dir / "install_bootstrap.sh").chmod(0o755)
        (work_dir / "launchctl").mkdir()
        shutil.copy2(DEVICE / "launchctl/launchctl", work_dir / "launchctl/launchctl")
        self._write_exec(work_dir / "askpass-sshpass", '#!/bin/sh\nshift 2\nexec "$@"\n')
        self._write_exec(bin_dir / "zstd", "#!/bin/sh\nexit 0\n")
        self._write_exec(bin_dir / "mount", "#!/bin/sh\necho 'md0 on / (hfs)'\necho '/dev/disk1s2 on /mnt2 (apfs)'\n")
        self._write_exec(bin_dir / "mount_apfs", "#!/bin/sh\nexit 0\n")
        self._write_exec(bin_dir / "sync", "#!/bin/sh\nexit 0\n")
        self._write_exec(
            bin_dir / "chown",
            f"""#!/bin/sh
owner="$1"; shift
printf '%s %s\\n' "$owner" "$*" >> "{chown_log}"
exit 0
""",
        )
        # stat -f %u returns 501 for apt cache / sileolists, 0 otherwise; -f %g returns 501 for partial.
        self._write_exec(
            bin_dir / "stat",
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "fmt = sys.argv[2]\n"
            "path = sys.argv[3]\n"
            "if fmt == '%z':\n"
            "    print(os.path.getsize(path))\n"
            "elif fmt == '%u':\n"
            "    print(501 if ('/archives' in path or '/sileolists' in path) else 0)\n"
            "elif fmt == '%g':\n"
            "    print(501 if ('/archives' in path or '/sileolists' in path) else 0)\n"
            "else:\n"
            "    sys.exit(1)\n",
        )
        # Fake ls -ldn returns 501:501 for archives/partial and 0:0 for everything else;
        # `ls -l sudo` returns -rwsr-xr-x.
        self._write_exec(
            bin_dir / "ls",
            "#!/usr/bin/env python3\n"
            "import subprocess, sys\n"
            "p = subprocess.run(['/bin/ls', *sys.argv[1:]], capture_output=True, text=True)\n"
            "if p.returncode != 0: sys.exit(p.returncode)\n"
            "if any(a.startswith('-') and 'n' in a[1:] for a in sys.argv[1:]):\n"
            "    out = []\n"
            "    for line in p.stdout.splitlines(keepends=True):\n"
            "        parts = line.split(None, 4)\n"
            "        if len(parts) >= 5 and parts[2].isdigit():\n"
            "            uid = '501' if ('/archives' in line or '/sileolists' in line) else '0'\n"
            "            line = f'{parts[0]} {parts[1]} {uid} {uid} {parts[4]}'\n"
            "        out.append(line)\n"
            "    sys.stdout.write(''.join(out))\n"
            "else:\n"
            "    sys.stdout.write(p.stdout)\n",
        )
        self._write_exec(
            bin_dir / "ssh",
            """#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in
        -o|-p) shift 2 ;;
        *) break ;;
    esac
done
shift
cmd="$*"
translated=$(printf '%s' "$cmd" | /usr/bin/sed \\
    -e "s# on /mnt# on __KEEP_MNT__#g" \\
    -e "s#/mnt2/#__MNT2__/#g" \\
    -e "s#/mnt2#__MNT2__#g" \\
    -e "s#__KEEP_MNT__#/mnt#g" \\
    -e "s#/sbin/mount_apfs#__BIN__/mount_apfs#g" \\
    -e "s#/sbin/mount#__BIN__/mount#g" \\
    -e "s#/usr/sbin/chown#__BIN__/chown#g")
PATH="__BIN__:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
exec /bin/sh -c "$translated"
""".replace("__MNT2__", str(mnt2)).replace("__BIN__", str(bin_dir)),
        )
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.root), "TMPDIR": str(self.root)}

        # Before install, --check reports MISSING_OR_DIFFERENT for 03sandbox.conf and BAD_MODE for partial.
        chk_before = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh"), "--check"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(chk_before.returncode, 0, chk_before.stdout + chk_before.stderr)
        self.assertIn("apt sandbox config", chk_before.stdout)
        self.assertIn("MISSING_OR_DIFFERENT", chk_before.stdout)
        self.assertIn("BAD_MODE(drwx------)", chk_before.stdout)

        # Resume install creates 03sandbox.conf (0644, 0:0) and resets archives/partial to 501:501 0755.
        inst = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh")],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)
        sandbox_conf = jb / "etc/apt/apt.conf.d/03sandbox.conf"
        self.assertTrue(sandbox_conf.is_file() and not sandbox_conf.is_symlink())
        self.assertEqual(sandbox_conf.read_text(encoding="utf-8"), 'APT::Sandbox::User "root";\n')
        self.assertEqual(sandbox_conf.stat().st_mode & 0o777, 0o644)
        self.assertEqual((jb / "var/cache/apt/archives/partial").stat().st_mode & 0o777, 0o755)
        chown_entries = chown_log.read_text(encoding="utf-8")
        self.assertIn("0:0", chown_entries)
        self.assertIn("501:501", chown_entries)

        # --check now reports exact and 501:501 0755.
        chk_after = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh"), "--check"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(chk_after.returncode, 0, chk_after.stdout + chk_after.stderr)
        self.assertRegex(chk_after.stdout, r"apt sandbox config\s+exact")
        self.assertRegex(chk_after.stdout, r"apt partial state\s+501:501 0755")

        # Tampered 03sandbox.conf content -> MISSING_OR_DIFFERENT in --check.
        sandbox_conf.write_text('APT::Sandbox::User "_apt";\n', encoding="utf-8")
        chk_bad = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh"), "--check"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertRegex(chk_bad.stdout, r"apt sandbox config\s+MISSING_OR_DIFFERENT")

        # Losing setuid on ANY of the 8 bootstrap binaries fails closed in both rootless and roothide.
        sandbox_conf.write_text('APT::Sandbox::User "root";\n', encoding="utf-8")
        for target_rel in (
            "usr/bin/su",
            "usr/bin/passwd",
            "usr/bin/login",
            "usr/bin/chpass",
            "usr/bin/newgrp",
            "usr/bin/quota",
            "usr/sbin/shshd",
        ):
            p = jb / target_rel
            p.chmod(0o755)
            try:
                res_lost = subprocess.run(
                    ["/bin/zsh", str(work_dir / "install_bootstrap.sh")],
                    capture_output=True, text=True, env=env, check=False,
                )
                self.assertNotEqual(res_lost.returncode, 0, target_rel)
                self.assertIn(f"{Path(target_rel).name} setuid root", res_lost.stdout)
            finally:
                p.chmod(0o4755)

        # Non-root ownership reported by ls -ln on `su` fails closed.
        ls_bak = (bin_dir / "ls").read_text(encoding="utf-8")
        try:
            self._write_exec(
                bin_dir / "ls",
                ls_bak.replace(
                    "uid = '501' if ('/archives' in line or '/sileolists' in line) else '0'",
                    "uid = '501' if ('/archives' in line or '/sileolists' in line or '/usr/bin/su' in line) else '0'",
                ),
            )
            res_uid = subprocess.run(
                ["/bin/zsh", str(work_dir / "install_bootstrap.sh")],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertNotEqual(res_uid.returncode, 0)
            self.assertIn("BAD_OWNER(501:501)", res_uid.stdout)
        finally:
            self._write_exec(bin_dir / "ls", ls_bak)

        # Symlinked `passwd` fails closed.
        passwd_p = jb / "usr/bin/passwd"
        passwd_p.unlink()
        passwd_p.symlink_to("/bin/sh")
        res_sym = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh")],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertNotEqual(res_sym.returncode, 0)
        self.assertIn("SYMLINK", res_sym.stdout)

        # RootHide mode verifies all 7 OwnGoal Stripe setuid binaries (no shshd).
        rh_mnt2 = self.root / "bs-rh-mnt2"
        rh_jb = rh_mnt2 / "containers/Bundle/Application/.jbroot-0123456789ABCDEF"
        for d in (
            rh_jb / "usr/bin",
            rh_jb / "etc/apt/apt.conf.d",
            rh_jb / "var/cache/apt/archives/partial",
            rh_jb / "var/lib/apt/sileolists/partial",
        ):
            d.mkdir(parents=True, exist_ok=True)
        (rh_jb / ".jbroot").symlink_to(".")
        (rh_jb / ".installed_usbl8r").write_bytes(b"")
        (rh_jb / ".procursus_strapped").write_bytes(b"")
        (rh_jb / ".thebootstrapped").write_text("5\n", encoding="utf-8")
        (rh_jb / "prep_bootstrap.sh").write_bytes(b"#!/bin/sh\n")
        (rh_jb / "bin").mkdir(parents=True, exist_ok=True)
        (rh_jb / "bin/sh").symlink_to("/bin/sh")
        self._write_exec(rh_jb / "usr/bin/apt", "#!/bin/sh\nexit 0\n")
        self._write_exec(rh_jb / "usr/bin/dpkg", "#!/bin/sh\nexit 0\n")
        self._write_exec(rh_jb / "usr/bin/launchctl", "#!/bin/sh\nexit 0\n")
        for rel in (
            "usr/bin/sudo",
            "usr/bin/su",
            "usr/bin/passwd",
            "usr/bin/login",
            "usr/bin/chpass",
            "usr/bin/newgrp",
            "usr/bin/quota",
        ):
            suid_p = rh_jb / rel
            suid_p.write_bytes(b"suid")
            suid_p.chmod(0o4755)
        (work_dir / "roothide_fixlinks.py").write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        self._write_exec(
            bin_dir / "ssh",
            (bin_dir / "ssh").read_text(encoding="utf-8").replace(str(mnt2), str(rh_mnt2)),
        )
        rh_env = {**env, "LITER8_JB_MODE": "roothide"}
        rh_ok = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh")],
            capture_output=True, text=True, env=rh_env, check=False,
        )
        self.assertEqual(rh_ok.returncode, 0, rh_ok.stdout + rh_ok.stderr)
        (rh_jb / "usr/bin/quota").chmod(0o755)
        rh_bad = subprocess.run(
            ["/bin/zsh", str(work_dir / "install_bootstrap.sh")],
            capture_output=True, text=True, env=rh_env, check=False,
        )
        self.assertNotEqual(rh_bad.returncode, 0)
        self.assertIn("quota setuid root", rh_bad.stdout)

    def test_tweaksign_preserves_setuid_and_fails_if_lost(self):
        ts_root = self.root / "tweaksign-test/.jbroot-0123456789ABCDEF"
        ts_bin = ts_root / "usr/libexec/liter8/tweaksign"
        tweak_dir = ts_root / "usr/lib/TweakInject"
        pref_dir = ts_root / "Library/PreferenceBundles/Test.bundle"
        fake_bin = self.root / "tweaksign-bin"
        tweak_dir.mkdir(parents=True, exist_ok=True)
        pref_dir.mkdir(parents=True, exist_ok=True)
        fake_bin.mkdir(parents=True, exist_ok=True)
        ts_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(DEVICE / "tweaksign/tweaksign.sh", ts_bin)
        ts_bin.chmod(0o755)

        suid_dylib = tweak_dir / "suid.dylib"
        suid_dylib.write_bytes(b"\xcf\xfa\xed\xfemacho-suid")
        suid_dylib.chmod(0o4755)
        sgid_pref = pref_dir / "Test"
        sgid_pref.write_bytes(b"\xcf\xfa\xed\xfemacho-sgid")
        sgid_pref.chmod(0o2755)

        # Mock ldid that strips setuid/setgid when signing by writing a fresh 0755 file.
        self._write_exec(
            fake_bin / "ldid",
            """#!/bin/sh
case "$1" in
    -h)
        target="$2"
        base="${target##*/}"
        echo "Identifier=${base%.liter8-sign}"
        if grep -q "SIGNED" "$target" 2>/dev/null; then
            echo "CodeDirectory version=20400 flags=0x2(adhoc)"
        else
            echo "CodeDirectory version=20400 flags=0x0(none)"
        fi
        exit 0
        ;;
    -e)
        exit 0
        ;;
    -S*)
        target=""
        for a in "$@"; do target="$a"; done
        rm -f "$target"
        printf '\\317\\372\\355\\376SIGNED\\n' > "$target"
        chmod 0755 "$target"
        exit 0
        ;;
esac
exit 0
""",
        )
        env = {"PATH": f"{fake_bin}:/usr/bin:/bin:/usr/sbin:/sbin"}
        res_ok = subprocess.run([str(ts_bin)], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        self.assertIn("re-signed usr/lib/TweakInject/suid.dylib ad-hoc", res_ok.stdout)
        self.assertIn("re-signed Library/PreferenceBundles/Test.bundle/Test ad-hoc", res_ok.stdout)
        self.assertEqual(suid_dylib.stat().st_mode & 0o7777, 0o4755)
        self.assertEqual(sgid_pref.stat().st_mode & 0o7777, 0o2755)

        # Now reset suid_dylib to unsigned 04755 and stub chmod to drop 04000 -> must fail and not clobber target.
        orig_bytes = b"\xcf\xfa\xed\xfeORIG_SUID"
        suid_dylib.write_bytes(orig_bytes)
        suid_dylib.chmod(0o4755)
        self._write_exec(fake_bin / "chmod", "#!/bin/sh\n/bin/chmod 0755 \"$2\"\n")
        res_fail = subprocess.run([str(ts_bin)], capture_output=True, text=True, env=env, check=False)
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("setuid/setgid mode lost", res_fail.stderr)
        self.assertEqual(suid_dylib.read_bytes(), orig_bytes)
        self.assertEqual(suid_dylib.stat().st_mode & 0o7777, 0o4755)
        self.assertFalse(tweak_dir.joinpath("suid.dylib.liter8-sign").exists())

    def test_sshrd_provision_wifi_keychain_mutual_exclusion_and_sha256_verification(self):
        provisioner = (DEVICE / "sshrd_provision.sh").read_text(encoding="utf-8")
        self.assertIn('verify_system_dylib "l8keychain dylib" "$PAYLOAD_DIR/l8keychain.dylib"', provisioner)
        self.assertIn('verify_system_dylib "l8trustd dylib" "$PAYLOAD_DIR/l8trustd.dylib"', provisioner)
        self.assertIn('verify_system_dylib "l8usermanager dylib" "$PAYLOAD_DIR/l8usermanager.dylib"', provisioner)
        self.assertIn('verify_jbtool_sha "jbboot.sh System"', provisioner)
        self.assertIn('verify_jbtool_sha "personaalloc System"', provisioner)
        self.assertIn('verify_jbtool_sha "pfwatch System"', provisioner)
        self.assertIn('verify_jbtool_sha "pfruntimeprobe"', provisioner)

        work_dir = self.root / "prov-work"
        bin_dir = self.root / "prov-bin"
        tools_dir = self.root / "tools"
        mnt1 = self.root / "prov-mnt1"
        mnt2 = self.root / "prov-mnt2"
        mnt6 = self.root / "prov-mnt6"
        for d in (
            work_dir / "payload/tweaks/TweakInject",
            work_dir / "boot",
            work_dir / "spawnprobe",
            work_dir / "photoforce",
            work_dir / "ddiwatch",
            work_dir / "boothelper",
            work_dir / "reboot",
            work_dir / "launchdhook",
            bin_dir,
            tools_dir,
            mnt1 / "Applications/Sileo.app",
            mnt1 / "Applications/Setup.app",
            mnt1 / "bin",
            mnt1 / "sbin",
            mnt1 / "usr/lib/TweakInject",
            mnt1 / "usr/libexec",
            mnt1 / "usr/local/bin",
            mnt1 / "usr/sbin",
            mnt1 / "private/etc",
            mnt1 / "System/Library/Frameworks/LocalAuthentication.framework/Support",
            mnt1 / "System/Library/Frameworks/CryptoTokenKit.framework",
            mnt1 / "System/Library/Frameworks/CoreTelephony.framework/Support",
            mnt1 / "System/Library/xpc",
            mnt2 / "jb/usr/bin",
            mnt2 / "jb/usr/lib/TweakInject",
            mnt2 / "jb/usr/lib/ellekit",
            mnt2 / "jb/usr/share/doc/ellekit",
            mnt2 / "jb/etc",
            mnt2 / "root/Library/Lockdown",
            mnt2 / "root/.liter8",
            mnt2 / "Keychains",
            mnt2 / "db/com.apple.xpc.launchd",
            mnt6,
        ):
            d.mkdir(parents=True, exist_ok=True)

        for name in (
            "sshrd_provision.sh",
            "apfs_role.py",
            "patch_launchd_cache.py",
            "add_jbboot.py",
            "add_ddi_services.py",
            "patch_watchdogd_job.py",
            "ellekit.pin",
        ):
            shutil.copy2(DEVICE / name, work_dir / name)
        (work_dir / "common").mkdir(parents=True, exist_ok=True)
        shutil.copy2(DEVICE / "common/jbroot.sh", work_dir / "common/jbroot.sh")
        (work_dir / "sshrd_provision.sh").chmod(0o755)
        self._write_exec(work_dir / "askpass-sshpass", '#!/bin/sh\nshift 2\nexec "$@"\n')
        self._write_exec(work_dir / "patch_setup.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        self._write_exec(
            work_dir / "userland_fixups.py",
            "#!/usr/bin/env python3\nimport shutil, sys\n"
            "if len(sys.argv) >= 6 and sys.argv[1] == 'binary':\n"
            "    shutil.copyfile(sys.argv[3], sys.argv[4])\n"
            "    open(sys.argv[5], 'w').write('[]\\n')\n"
            "sys.exit(0)\n",
        )
        self._write_exec(work_dir / "launchdhook/verify_diff.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        shutil.copy2(DEVICE / "launchdhook/patch_launchd.py", work_dir / "launchdhook/patch_launchd.py")
        (work_dir / "launchdhook/lhook.deny").write_text("launchd\n", encoding="utf-8")

        self._write_exec(
            tools_dir / "ldid_macosx_arm64",
            """#!/bin/sh
ident=""
ents=""
target=""
for a in "$@"; do
    case "$a" in
        -v) echo "Link Identity Editor"; exit 1 ;;
        -e)
            last=""
            for x in "$@"; do last="$x"; done
            base=$(basename "$last")
            case "$base" in
                *.dylib|*.dylib.*) ;;
                *l8reboot*)
                    cat <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.private.xpc.launchd.userspace-reboot</key><true/>
<key>platform-application</key><true/>
<key>com.apple.private.security.no-container</key><true/>
<key>com.apple.private.security.storage.AppBundles</key><true/>
<key>com.apple.private.security.storage.AppDataContainers</key><true/>
</dict></plist>
PLIST
                    ;;
                *l8boot*|*l8roothide*|*lhookctl*|*l8sepbag*)
                    cat <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>platform-application</key><true/>
<key>com.apple.private.security.no-container</key><true/>
<key>com.apple.private.security.storage.AppBundles</key><true/>
<key>com.apple.private.security.storage.AppDataContainers</key><true/>
</dict></plist>
PLIST
                    ;;
                tweak.readback|tweak.staged|verify.tweak|*.readback|*.staged)
                    if grep -qa 'sepbag' "$last" 2>/dev/null; then
                        cat <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>platform-application</key><true/>
<key>com.apple.private.security.no-container</key><true/>
<key>com.apple.private.security.storage.AppBundles</key><true/>
<key>com.apple.private.security.storage.AppDataContainers</key><true/>
</dict></plist>
PLIST
                    fi
                    ;;
            esac
            exit 0
            ;;
        -I*) ident="${a#-I}" ;;
        -S*) ents="${a#-S}" ;;
        -C*) ;;
        *) target="$a" ;;
    esac
done
if [ -n "$target" ] && [ -f "$target" ]; then
    args="-f -s -"
    if [ -n "$ident" ]; then args="$args -i $ident"; fi
    if [ -n "$ents" ] && [ -s "$ents" ]; then
        exec /usr/bin/codesign $args --entitlements "$ents" "$target" >/dev/null 2>&1
    fi
    exec /usr/bin/codesign $args "$target" >/dev/null 2>&1
fi
exit 0
""",
        )
        self._write_exec(tools_dir / "gtar", "#!/bin/sh\necho 'tar (GNU tar) 1.35'\n")
        self._write_exec(bin_dir / "gtar", "#!/bin/sh\necho 'tar (GNU tar) 1.35'\n")
        self._write_exec(bin_dir / "timeout", '#!/bin/sh\nshift; exec "$@"\n')
        self._write_exec(bin_dir / "codesign", '#!/bin/sh\necho "Identifier=com.apple.purplebuddy"\necho "flags=0x2(adhoc)"\nexit 0\n')
        self._write_exec(bin_dir / "lipo", "#!/bin/sh\necho 'arm64 arm64e'\n")
        self._write_exec(bin_dir / "sync", "#!/bin/sh\nexit 0\n")
        self._write_exec(bin_dir / "chown", "#!/bin/sh\nexit 0\n")
        self._write_exec(bin_dir / "mount_apfs", "#!/bin/sh\nexit 0\n")
        self._write_exec(
            bin_dir / "mount",
            "#!/bin/sh\necho 'md0 on / (hfs, local, read-only)'\n"
            "echo '/dev/disk1s1 on /mnt1 (apfs, local)'\n"
            "echo '/dev/disk1s2 on /mnt2 (apfs, local)'\n"
            "echo '/dev/disk1s6 on /mnt6 (apfs, local, read-only)'\n",
        )
        self._write_exec(
            bin_dir / "ioreg",
            "#!/bin/sh\ncat <<'EOF'\n"
            '+-o System@1 <class AppleAPFSVolume, id 0x1>\n  "Role" = ("System")\n  "BSD Name" = "disk1s1"\n'
            '+-o Data@2 <class AppleAPFSVolume, id 0x2>\n  "Role" = ("Data")\n  "BSD Name" = "disk1s2"\n'
            '+-o Preboot@6 <class AppleAPFSVolume, id 0x6>\n  "Role" = ("Preboot")\n  "BSD Name" = "disk1s6"\n'
            "EOF\n",
        )
        self._write_exec(
            bin_dir / "ls",
            "#!/usr/bin/env python3\n"
            "import subprocess, sys\n"
            "p = subprocess.run(['/bin/ls', *sys.argv[1:]], capture_output=True, text=True)\n"
            "if p.stderr: sys.stderr.write(p.stderr)\n"
            "if p.returncode != 0: sys.exit(p.returncode)\n"
            "if any(a.startswith('-') and 'n' in a[1:] for a in sys.argv[1:]):\n"
            "    out = []\n"
            "    for line in p.stdout.splitlines(keepends=True):\n"
            "        parts = line.split(None, 4)\n"
            "        if len(parts) >= 5 and parts[2].isdigit():\n"
            "            line = f'{parts[0]} {parts[1]} 0 0 {parts[4]}'\n"
            "        out.append(line)\n"
            "    sys.stdout.write(''.join(out))\n"
            "else:\n"
            "    sys.stdout.write(p.stdout)\n",
        )
        self._write_exec(
            bin_dir / "ssh",
            """#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in
        -o|-p) shift 2 ;;
        *) break ;;
    esac
done
shift
cmd="$*"
translated=$(printf '%s' "$cmd" | /usr/bin/sed \\
    -e "s# on /mnt# on __KEEP_MNT__#g" \\
    -e "s#/mnt1/#__MNT1__/#g" -e "s#/mnt1#__MNT1__#g" \\
    -e "s#/mnt2/#__MNT2__/#g" -e "s#/mnt2#__MNT2__#g" \\
    -e "s#/mnt6/#__MNT6__/#g" -e "s#/mnt6#__MNT6__#g" \\
    -e "s#__KEEP_MNT__#/mnt#g" \\
    -e "s#/sbin/mount_apfs#__BIN__/mount_apfs#g" \\
    -e "s#/sbin/mount#__BIN__/mount#g" \\
    -e "s#/usr/sbin/ioreg#__BIN__/ioreg#g" \\
    -e "s#/usr/sbin/chown#__BIN__/chown#g")
PATH="__BIN__:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
exec /bin/sh -c "$translated"
""".replace("__MNT1__", str(mnt1)).replace("__MNT2__", str(mnt2)).replace("__MNT6__", str(mnt6)).replace("__BIN__", str(bin_dir)),
        )

        # Populate valid device state + host payloads so verify passes.
        for app in ("Camera", "MobileSafari", "Calculator", "Maps", "Photos"):
            (mnt1 / f"Applications/{app}.app").mkdir(parents=True, exist_ok=True)
        gmr = mnt1 / "Applications/Sileo.app/giveMeRoot"
        gmr.write_bytes(b"gmr")
        gmr.chmod(0o4755)
        (mnt2 / "jb/.installed_usbl8r").write_bytes(b"")
        (mnt1 / "Applications/Setup.app/Setup").write_bytes(b"setup")
        (mnt1 / "Applications/Setup.app/Setup.orig").write_bytes(b"setup")
        self._write_exec(mnt1 / "bin/sh", "#!/bin/sh\n")
        for d_path in (
            mnt1 / "System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd",
            mnt1 / "usr/libexec/mobileactivationd",
            mnt1 / "System/Library/Frameworks/CryptoTokenKit.framework/ctkd",
            mnt1 / "usr/libexec/lockdownd",
            mnt1 / "usr/libexec/remotepairingdeviced",
            mnt1 / "usr/sbin/wifid",
            mnt1 / "System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
        ):
            d_path.write_bytes(b"daemon")
            d_path.with_name(d_path.name + ".orig").write_bytes(b"daemon")
        for dylib in (
            "l8pair.dylib",
            "l8remotepairing.dylib",
            "l8coreauth.dylib",
            "l8fdr.dylib",
            "l8keychain.dylib",
            "l8trustd.dylib",
            "l8usermanager.dylib",
        ):
            blob = f"dylib:{dylib}".encode()
            (work_dir / "payload" / dylib).write_bytes(blob)
            (mnt1 / "usr/lib" / dylib).write_bytes(blob)
        (work_dir / "payload/l8wifi.dylib").write_bytes(b"dylib:l8wifi.dylib")
        for m in (
            mnt1 / "usr/lib/.liter8-fdr-sik-bypass",
            mnt1 / "usr/lib/.liter8-remotepairing-fallback",
            mnt1 / "usr/lib/.liter8-keychain",
            mnt1 / "usr/lib/.liter8-trustd",
            mnt1 / "usr/lib/.liter8-usermanager",
            mnt2 / "root/Library/Lockdown/.liter8-pairing-fallback",
        ):
            m.write_bytes(b"")
            m.chmod(0o600)
        (mnt2 / "root/Library/Lockdown/liter8_pairing_key.der").write_bytes(b"der")
        sec_ent = self.root / "sec_ents.plist"
        sec_ent.write_text('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>\n', encoding="utf-8")
        sec_bin = mnt1 / "usr/libexec/securityd"
        subprocess.run(
            ["xcrun", "clang", "-x", "c", "-", "-arch", "arm64", "-Wl,-headerpad,0x400", "-o", str(sec_bin)],
            input="int main(void){return 0;}\n",
            text=True,
            check=True,
        )
        subprocess.run(
            ["/usr/bin/codesign", "-f", "-s", "-", "-i", "com.apple.securityd", "--entitlements", str(sec_ent), str(sec_bin)],
            capture_output=True,
            check=True,
        )
        shutil.copy2(sec_bin, sec_bin.with_name("securityd.orig"))
        subprocess.run(
            ["python3", str(work_dir / "launchdhook/patch_launchd.py"), str(sec_bin.with_name("securityd.orig")),
             "-o", str(sec_bin), "--path", "/usr/lib/l8keychain.dylib", "--apply"],
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["/usr/bin/codesign", "-f", "-s", "-", "-i", "com.apple.securityd", "--entitlements", str(sec_ent), str(sec_bin)],
            capture_output=True,
            check=True,
        )
        (mnt1 / "usr/libexec/trustd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8trustd.dylib\x00"
        )
        (mnt1 / "usr/libexec/usermanagerd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8usermanager.dylib\x00"
        )
        (mnt1 / "private/etc/passwd").write_text("_securityd:*:0:0::/var/empty:/usr/bin/false\n", encoding="utf-8")
        master = mnt2 / "Keychains/l8keychain.master"
        master.write_bytes(b"k" * 32)
        master.chmod(0o600)
        (mnt2 / "db/com.apple.xpc.launchd/disabled.plist").write_bytes(b"disabled")
        (work_dir / "t8030_apticket.der").write_bytes(b"ticket")
        (mnt1 / "private/etc/resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")

        for rel, dev_p in (
            ("boot/jbboot.sh", mnt1 / "usr/local/bin/jbboot.sh"),
            ("spawnprobe/personaalloc", mnt1 / "usr/local/bin/personaalloc"),
            ("photoforce/pfwatch", mnt1 / "usr/local/bin/pfwatch"),
            ("photoforce/pfruntimeprobe", mnt2 / "jb/usr/bin/pfruntimeprobe"),
            ("ddiwatch/ddiwatch", mnt1 / "usr/local/bin/ddiwatch"),
            ("boothelper/l8boot", mnt1 / "usr/local/bin/l8boot"),
            ("reboot/l8reboot", mnt1 / "usr/local/bin/l8reboot"),
            ("payload/uicache", mnt2 / "jb/usr/bin/uicache"),
        ):
            blob = f"tool:{rel}".encode()
            self._write_exec(work_dir / rel, blob.decode())
            self._write_exec(dev_p, blob.decode())
        pin = mnt2 / "root/.liter8/l8reboot.sha256"
        pin.parent.chmod(0o700)
        pin.write_text(hashlib.sha256(b"tool:reboot/l8reboot").hexdigest() + "\n", encoding="utf-8")
        pin.chmod(0o600)

        launchd_orig = b"stock-launchd"
        launchd_hooked = b"hooked-launchd"
        (work_dir / "payload/launchd.orig").write_bytes(launchd_orig)
        (work_dir / "payload/launchd.hooked").write_bytes(launchd_hooked)
        self._write_exec(mnt1 / "sbin/launchd", "hooked-launchd")
        self._write_exec(mnt1 / "sbin/launchd.bak", "stock-launchd")
        for name, dp in (
            ("lhook.dylib", mnt1 / "usr/lib/lhook"),
            ("systemhook.dylib", mnt1 / "usr/lib/systemhook.dylib"),
            ("sbextissue", mnt1 / "usr/local/bin/sbextissue"),
            ("lhookctl", mnt2 / "jb/usr/bin/lhookctl"),
        ):
            self._write_exec(work_dir / "payload" / name, f"bin:{name}")
            self._write_exec(dp, f"bin:{name}")
        (mnt2 / "jb/etc/lhook.deny").write_text("launchd\n", encoding="utf-8")

        from add_ddi_services import CACHE_KEY as DDI_KEY, DDI_SERVICES_JOB
        from add_jbboot import CACHE_KEY as JB_KEY, JBBOOT_JOB
        from patch_launchd_cache import CACHE_KEY as DB_KEY, DROPBEAR_JOB

        cache_doc = {
            "LaunchDaemons": {
                "/System/Library/LaunchDaemons/com.apple.watchdogd.plist": {
                    "Label": "com.apple.watchdogd",
                    "ProgramArguments": ["/usr/libexec/watchdogd"],
                    "MachServices": {
                        "com.apple.watchdogd.optin.registration": True,
                    },
                },
                DB_KEY: dict(DROPBEAR_JOB),
                JB_KEY: dict(JBBOOT_JOB),
                DDI_KEY: dict(DDI_SERVICES_JOB),
            }
        }
        (mnt1 / "System/Library/xpc/launchd.plist").write_bytes(plistlib.dumps(cache_doc, fmt=plistlib.FMT_BINARY))

        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(self.root),
            "TMPDIR": str(self.root),
            "LITER8_SELF": "/usr/bin/true",
            "LITER8_LAUNCHD_SHA": hashlib.sha256(launchd_orig).hexdigest(),
            "LITER8_LAUNCHD_CACHE_SHA": "0" * 64,
            "LITER8_LAUNCHD_CACHE_DAEMONS": "1",
            "LITER8_SETUP_METHODS": "5",
        }

        # 1. Selective `wifi` when .liter8-keychain exists skips cleanly and writes no wifi files.
        res_wifi = subprocess.run(
            [str(work_dir / "sshrd_provision.sh"), "wifi"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(res_wifi.returncode, 0, res_wifi.stdout + res_wifi.stderr)
        self.assertIn("refusing to install l8wifi while /mnt1/usr/lib/.liter8-keychain is present", res_wifi.stdout)
        self.assertFalse((mnt1 / "usr/lib/l8wifi.dylib").exists())
        self.assertFalse((mnt1 / "usr/lib/.liter8-wifi-credentials").exists())

        # 2. Selective `keychain` (without `wifi`) unconditionally retires stale l8wifi artifacts.
        (mnt1 / "usr/lib/l8wifi.dylib").write_bytes(b"stale-wifi")
        (mnt1 / "usr/lib/.liter8-wifi-credentials").write_bytes(b"")
        (mnt1 / "usr/sbin/wifid").write_bytes(b"patched-wifid")
        (mnt1 / "usr/sbin/wifid.orig").write_bytes(b"stock-wifid")
        res_kc = subprocess.run(
            [str(work_dir / "sshrd_provision.sh"), "keychain"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(res_kc.returncode, 0, res_kc.stdout + res_kc.stderr)
        self.assertIn("l8wifi fallback retired", res_kc.stdout)
        self.assertFalse((mnt1 / "usr/lib/l8wifi.dylib").exists())
        self.assertFalse((mnt1 / "usr/lib/.liter8-wifi-credentials").exists())
        self.assertEqual((mnt1 / "usr/sbin/wifid").read_bytes(), b"stock-wifid")

        # 3. SHA-256 verification fails on tampering of any of the 6 binaries/scripts.
        targets = [
            ("l8keychain dylib", mnt1 / "usr/lib/l8keychain.dylib"),
            ("l8trustd dylib", mnt1 / "usr/lib/l8trustd.dylib"),
            ("l8usermanager dylib", mnt1 / "usr/lib/l8usermanager.dylib"),
            ("jbboot.sh System", mnt1 / "usr/local/bin/jbboot.sh"),
            ("personaalloc System", mnt1 / "usr/local/bin/personaalloc"),
            ("pfwatch System", mnt1 / "usr/local/bin/pfwatch"),
            ("pfruntimeprobe", mnt2 / "jb/usr/bin/pfruntimeprobe"),
        ]
        for label, target in targets:
            original = target.read_bytes()
            try:
                target.write_bytes(b"tampered")
                res_chk = subprocess.run(
                    [str(work_dir / "sshrd_provision.sh"), "--check"],
                    capture_output=True, text=True, env=env, check=False,
                )
                self.assertNotEqual(res_chk.returncode, 0, f"expected fail for {label}")
                self.assertRegex(res_chk.stdout, rf"{re.escape(label)}\s+MISMATCH")
            finally:
                target.write_bytes(original)


        # 4. Armed .liter8-lsrebuild and .liter8-files fail --check (first boot must stay inert),
        # and `tweaks` step sets them aside to *.pre-provision.
        lsrebuild_marker = mnt2 / "jb/.liter8-lsrebuild"
        lsrebuild_marker.write_bytes(b"")
        lsrebuild_marker.chmod(0o644)
        files_marker = mnt2 / "jb/.liter8-files"
        files_marker.write_bytes(b"")
        files_marker.chmod(0o644)
        res_armed = subprocess.run(
            [str(work_dir / "sshrd_provision.sh"), "--check"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertNotEqual(res_armed.returncode, 0)
        self.assertRegex(res_armed.stdout, r"l8lsrebuild first boot\s+ENABLED")
        self.assertRegex(res_armed.stdout, r"l8files first boot\s+ENABLED")
        shutil.rmtree(work_dir / "payload/tweaks")
        res_tweaks = subprocess.run(
            [str(work_dir / "sshrd_provision.sh"), "tweaks"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(res_tweaks.returncode, 0, res_tweaks.stdout + res_tweaks.stderr)
        self.assertFalse(lsrebuild_marker.exists())
        self.assertFalse(files_marker.exists())
        self.assertTrue((mnt2 / "jb/.liter8-lsrebuild.pre-provision").is_file())
        self.assertTrue((mnt2 / "jb/.liter8-files.pre-provision").is_file())

        # 5. Missing l8usermanager marker and non-weak usermanagerd load command fail --check.
        um_marker = mnt1 / "usr/lib/.liter8-usermanager"
        um_marker.unlink()
        res_no_um_marker = subprocess.run(
            [str(work_dir / "sshrd_provision.sh"), "--check"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertNotEqual(res_no_um_marker.returncode, 0)
        self.assertRegex(res_no_um_marker.stdout, r"l8usermanager enable marker\s+MISSING")
        um_marker.write_bytes(b"")
        um_marker.chmod(0o600)

        um_bin = mnt1 / "usr/libexec/usermanagerd"
        um_orig_bytes = um_bin.read_bytes()
        try:
            um_bin.write_bytes(
                b"\x00" * 32 + b"\x0c\x00\x00\x00" + b"\x00" * 20 + b"/usr/lib/l8usermanager.dylib\x00"
            )
            res_non_weak = subprocess.run(
                [str(work_dir / "sshrd_provision.sh"), "--check"],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertNotEqual(res_non_weak.returncode, 0)
            self.assertRegex(
                res_non_weak.stdout,
                r"usermanagerd weak load\s+MISSING:.*not LC_LOAD_WEAK_DYLIB",
            )
        finally:
            um_bin.write_bytes(um_orig_bytes)


if __name__ == "__main__":
    unittest.main()
