#!/usr/bin/env python3
"""Focused tests for the generic Python/Swift workflow boundary."""

import copy
import json
import re
import hashlib
import io
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.request
from urllib.parse import quote_from_bytes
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
    devicetree_plan,
    has_txm,
    normal_boot_plans,
    publish_directory,
    ticket_from_environment,
    write_boot_manifest,
)
# What the j171aap profile will declare: A12/PPL, no SPTM and so no PMP or WCH.
J171AAP_OPTIONAL = frozenset({"Ap,SecurePageTableMonitor", "PMP", "WCHFirmwareUpdater"})
J171AAP_COMPONENTS = {
    name: f"Firmware/{name}.im4p" for name in (
        "RestoreLogo", "ANE", "AOP", "AVE", "GFX", "ISP",
        "RestoreTrustCache", "SIO", "SEP",
    )
}

from device_boot import (  # noqa: E402
    _warn_if_host_tool_failed,
    boot as boot_device,
    selected_firmware_sequence,
    validate_boot_set,
)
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
        self.assertIn(
            'verify_system_dylib "l8boot System" boothelper/l8boot /mnt1/usr/local/bin/l8boot',
            provisioner,
        )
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
            "schema": 2,
            "profileID": "fixture-profile",
            "sourceRoot": str(self.source),
            "components": {"iBSS": "Firmware/dfu/iBSS.im4p"},
            "bootPlan": {
                "normalIBSSAdditionalPlans": ["ibss-skip-display-init"],
                "restoreIBSSAdditionalPlans": ["ibss-skip-display-init"],
                "preservesIM4PCompression": False,
                "normalBootUsesStaticTrustCache": False,
                "optionalPassthroughFirmware": [],
            },
        }))
        self.environment = {
            "LITER8_CONTEXT": str(self.context_file),
            "LITER8_SELF": str(self.liter8),
            "LITER8_RESOURCE_DIR": str(self.resources),
        }

    def tearDown(self):
        self.temporary.cleanup()

    def make_context(self, **overrides) -> Context:
        """Build a Context over this fixture's directories, with any fields overridden."""
        fields = {
            "profile_id": "fixture-profile",
            "work": self.work,
            "source": self.source,
            "cfw": self.work / "CFW",
            "components": {},
            "liter8": self.liter8,
            "resources": self.resources,
        }
        return Context(**(fields | overrides))

    @contextmanager
    def workspace(self):
        """Run in the work directory with only the fixture environment, then restore both."""
        previous = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, self.environment, clear=True):
                yield
        finally:
            os.chdir(previous)

    def test_loads_manifest_component_without_build_specific_names(self):
        with self.workspace():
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

    def test_rejects_context_without_reviewed_boot_plan(self):
        document = json.loads(self.context_file.read_text())
        del document["bootPlan"]
        self.context_file.write_text(json.dumps(document))
        with self.workspace():
            with self.assertRaisesRegex(WorkflowError, "no reviewed boot plan"):
                Context.load()

    def test_rejects_boot_plan_without_compression_policy(self):
        document = json.loads(self.context_file.read_text())
        del document["bootPlan"]["preservesIM4PCompression"]
        self.context_file.write_text(json.dumps(document))
        with self.workspace():
            with self.assertRaisesRegex(WorkflowError, "no IM4P compression policy"):
                Context.load()

    def test_compression_policy_reaches_apply_and_repack(self):
        document = json.loads(self.context_file.read_text())
        document["bootPlan"]["preservesIM4PCompression"] = True
        self.context_file.write_text(json.dumps(document))
        with self.workspace():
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

    def test_rejects_unknown_hardware_boot_plan(self):
        document = json.loads(self.context_file.read_text())
        document["bootPlan"]["normalIBSSAdditionalPlans"] = ["unknown-board-patch"]
        self.context_file.write_text(json.dumps(document))
        with self.workspace():
            with self.assertRaisesRegex(WorkflowError, "unsupported normal iBSS plans"):
                Context.load()

    def test_rejects_context_path_that_escapes_firmware_tree(self):
        document = json.loads(self.context_file.read_text())
        document["components"]["iBSS"] = "../outside.im4p"
        self.context_file.write_text(json.dumps(document))
        with self.workspace():
            context = Context.load()
            with self.assertRaises(WorkflowError):
                context.component("iBSS")

    def test_records_exact_artifact_hash(self):
        artifact = self.work / "patched.im4p"
        artifact.write_bytes(b"patched firmware")
        with self.workspace():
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

    def test_cfw_uses_an_atomic_writable_clone(self):
        """A CFW tree must not require a second physical 10-GB copy."""
        source_file = self.source / "large-firmware-image"
        source_file.write_bytes(b"firmware" * 1024)
        source_file.chmod(0o444)
        context = self.make_context()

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
        context = self.make_context()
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
        self.assertTrue(applied_output.name.startswith(".DeviceTree.im4p.liter8-"))
        self.assertFalse(applied_output.name.startswith(".."))

    def test_apply_patches_and_records_in_one_liter8_process(self):
        target = self.work / "kernelcache"
        target.write_bytes(b"clean")
        context = self.make_context()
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
        context = self.make_context()

        with patch(
            "liter8_workflow.run",
            side_effect=WorkflowError("pre-image mismatch"),
        ):
            with self.assertRaisesRegex(WorkflowError, "pre-image mismatch"):
                context.apply("kernel", "restore", target, record_name="kernel-restore")

        self.assertEqual(target.read_bytes(), b"previous output")
        self.assertFalse((self.work / "patch-records/kernel-restore.json").exists())

    def test_rootfs_validation_binds_build_and_launchd(self):
        """A mounted DMG is trusted only after build and launchd checks agree."""
        mount = self.root / "rootfs-mount"
        version = mount / "System/Library/CoreServices/SystemVersion.plist"
        launchd = mount / "sbin/launchd"
        launchd_cache = mount / "System/Library/xpc/launchd.plist"
        version.parent.mkdir(parents=True)
        launchd.parent.mkdir(parents=True)
        launchd_cache.parent.mkdir(parents=True)
        version.write_bytes(plistlib.dumps({
            "ProductVersion": "27.0",
            "ProductBuildVersion": "24A5390f",
        }))
        launchd.write_bytes(b"reviewed launchd")
        launchd_cache.write_bytes(plistlib.dumps({"LaunchDaemons": {"fixture": {}}}))
        expected = rootfs_workflow.sha256_file(launchd)
        expected_cache = rootfs_workflow.sha256_file(launchd_cache)
        context = self.make_context(
            components={"OS": "OS.dmg.aea"}, product_version="27.0", build="24A5390f"
        )

        with patch.dict(os.environ, {
            "LITER8_LAUNCHD_SHA": expected,
            "LITER8_LAUNCHD_CACHE_SHA": expected_cache,
            "LITER8_LAUNCHD_CACHE_DAEMONS": "1",
        }):
            details = rootfs_workflow.validate_rootfs(context, mount)

        self.assertEqual(details["build"], "24A5390f")
        self.assertEqual(details["launchdSHA256"], expected)
        self.assertEqual(details["launchdCacheSHA256"], expected_cache)
        self.assertEqual(details["launchdCacheDaemonCount"], "1")

    def test_rootfs_validation_rejects_another_build(self):
        mount = self.root / "wrong-rootfs"
        version = mount / "System/Library/CoreServices/SystemVersion.plist"
        launchd = mount / "sbin/launchd"
        launchd_cache = mount / "System/Library/xpc/launchd.plist"
        version.parent.mkdir(parents=True)
        launchd.parent.mkdir(parents=True)
        launchd_cache.parent.mkdir(parents=True)
        version.write_bytes(plistlib.dumps({
            "ProductVersion": "27.0",
            "ProductBuildVersion": "another-build",
        }))
        launchd.write_bytes(b"launchd")
        launchd_cache.write_bytes(plistlib.dumps({"LaunchDaemons": {}}))
        context = self.make_context(product_version="27.0", build="24A5390f")

        with self.assertRaisesRegex(WorkflowError, "expected 27.0.*24A5390f"):
            rootfs_workflow.validate_rootfs(context, mount)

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
            "schema": 1,
            "profileID": "fixture-profile",
            "productVersion": "27.0",
            "build": "24A5390f",
            "launchdSHA256": "reviewed-launchd",
            "launchdCacheSHA256": "reviewed-cache",
            "launchdCacheDaemonCount": "731",
            "image": str(image),
            "mountpoint": str(mountpoint),
        }))
        context = self.make_context(product_version="27.0", build="24A5390f")

        rootfs = prepared_rootfs(context, {
            "LITER8_LAUNCHD_SHA": "reviewed-launchd",
            "LITER8_LAUNCHD_CACHE_SHA": "reviewed-cache",
            "LITER8_LAUNCHD_CACHE_DAEMONS": "731",
        })
        self.assertEqual(rootfs, mountpoint.resolve())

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
        context = self.make_context(resources=SCRIPTS.parent)

        with self.assertRaisesRegex(RuntimeError, "simulated restore failure"):
            with redirect_stdout(io.StringIO()):
                with managed_tss_proxy(context) as url:
                    with urllib.request.urlopen(f"{url}/health") as response:
                        self.assertEqual(response.read(), b"ok\n")
                    pid = int((self.work / "tss-proxy.pid").read_text())
                    os.kill(pid, 0)
                    raise RuntimeError("simulated restore failure")
        self.assertFalse((self.work / "tss-proxy.pid").exists())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_restore_log_paths_are_durable_and_stage_output_is_visible(self):
        context = self.make_context(resources=SCRIPTS.parent)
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
        with self.workspace():
            context = Context.load()
            with self.assertRaisesRegex(WorkflowError, "SHA-256"):
                build_sshrd(context, self.work / "ticket", self.work / "rd.img4")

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
        context = self.make_context(
            profile_id="iphone12,1-n104ap-24A5390f", resources=SCRIPTS.parent
        )

        runtime = prepare_runtime(context)
        self.assertEqual(
            sha256_file(runtime / "bootstrap_1900.tar.zst"),
            BOOTSTRAP_SHA256,
        )
        self.assertEqual(sha256_file(runtime / "ssh.tar.gz"), SSHRD_PAYLOAD_SHA256)
        self.assertTrue((runtime.parent / "tools/sshpass").is_symlink())

        # Generated payloads are intentionally resumable across CLI runs.
        generated = runtime / "payload/operator-note"
        generated.parent.mkdir(exist_ok=True)
        generated.write_text("keep me")
        self.assertEqual(prepare_runtime(context), runtime)
        self.assertEqual(generated.read_text(), "keep me")

    def test_device_runtime_refresh_does_not_replace_built_payloads(self):
        """A post-provision check must retain this run's device references."""
        device = self.resources / "device"
        payloads = self.resources / "payloads"
        tools = self.resources / "tools"
        for directory in (device, payloads, tools):
            directory.mkdir()
        bootstrap = device / "bootstrap_1900.tar.zst"
        ssh = payloads / "ssh.tar.gz"
        oslog = payloads / "oslog"
        for artifact in (bootstrap, ssh, oslog):
            artifact.write_bytes(b"fixture")
        (tools / "sshpass").write_bytes(b"fixture")

        generated = (
            "payload/l8pair.dylib",
            "payload/lhookctl",
            "payload/tweaks/TweakInject/l8localauth.dylib",
            "boothelper/l8boot",
            "launchdhook/lhookctl",
        )
        for relative in generated:
            artifact = device / relative
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_bytes(b"stale source build")
        script = device / "sshrd_provision.sh"
        script.write_text("old source")

        context = self.make_context()
        with (
            patch("device_provision.BOOTSTRAP_SHA256", sha256_file(bootstrap)),
            patch("device_provision.SSHRD_PAYLOAD_SHA256", sha256_file(ssh)),
            patch("device_provision.OSLOG_SHA256", sha256_file(oslog)),
        ):
            runtime = prepare_runtime(context)
            for relative in generated:
                self.assertFalse((runtime / relative).exists(), relative)
                artifact = runtime / relative
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(b"current runtime build")
            script.write_text("updated source")
            self.assertEqual(prepare_runtime(context), runtime)

        self.assertEqual((runtime / "sshrd_provision.sh").read_text(), "updated source")
        for relative in generated:
            self.assertEqual((runtime / relative).read_bytes(), b"current runtime build")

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
        self.assertEqual(len(standalone), 2, "install and report_all loops")
        self.assertEqual(installer.count("report_all || "), 2, "--check and verify calls")
        for block in standalone:
            loop = block.split("done", 1)[0]
            self.assertNotIn("exit 1", loop)
            self.assertNotIn("failed=1", loop)
            self.assertNotIn("fail=1", loop)
        # The digest-pinned archive is a local resource, so a missing member there
        # stays fail-closed in the staging preflight.
        preflight = installer.split('for e in "${FILES[@]}" "${OPTIONAL_FILES[@]}"', 1)
        self.assertEqual(len(preflight), 2)
        self.assertIn("not in the tarball", preflight[1].split("done", 1)[0])

    def test_setup_shell_owns_its_usb_forward_and_reports_transport_failure(self):
        """A refused SSH connection must not be mislabeled as missing zsh."""
        setup = (SCRIPTS.parent / "device/setup_shell.sh").read_text()
        connection = (SCRIPTS.parent / "device/normal_boot_ssh.zsh").read_text()
        self.assertIn(". ./normal_boot_ssh.zsh", setup)
        self.assertIn("connect_normal_boot", setup)
        self.assertIn("iproxy 2222 22", connection)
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
        self.assertIn("deploy_system_library l8pair pairing", provisioner)
        self.assertIn("deploy_system_library l8remotepairing pairing", provisioner)
        self.assertIn("deploy_system_library l8coreauth pairing", provisioner)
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

    def test_every_single_line_must_dev_command_prints_its_marker(self):
        """must_dev succeeds only when the device output contains DONE_OK.

        A command that never echoes the marker fails even when it worked,
        which is how the trustd backup stopped every fresh provision.
        """
        provisioner = (DEVICE / "sshrd_provision.sh").read_text()
        calls = re.findall(r'must_dev "([^"\n]*)"', provisioner)
        self.assertTrue(calls, "no single-line must_dev calls found")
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
        self.assertIn("$RAMDISK_CHOWN 0:0 '$1' || exit 1", provisioner)
        self.assertIn("create_marker /mnt1/usr/lib/.liter8-keychain l8keychain", provisioner)
        self.assertIn("chmod 0755 /mnt2/Keychains", provisioner)
        self.assertNotIn("mkdir -p /mnt2/Keychains", provisioner)
        self.assertNotRegex(provisioner, r"(?m)^\s*chown ", "a bare chown silently fails on the ramdisk")
        bodies = []
        for name in ("securityd_uid", "keychain_master_state"):
            match = re.search(rf"^{name}\(\) {{\n.*?^}}\n", provisioner, re.M | re.S)
            self.assertIsNotNone(match, f"{name}() is no longer defined in sshrd_provision.sh")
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
        context = self.make_context(
            profile_id="iphone12,1-n104ap-24A5390f", resources=SCRIPTS.parent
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
            broken = self.make_context(
                profile_id="iphone12,1-n104ap-24A5390f", resources=resources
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
        self.assertNotIn("FAIL=1", report.group(1))

        # The host helper reads the device's log through the same path.
        self.assertIn("/var/root/oslog", logdev)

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

        (self.work / "Ramdisk/iBEC.img4").write_bytes(b"tampered")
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

    def test_live_sep_selects_matching_kernel_and_devicetree(self):
        self.assertEqual(
            normal_boot_plans(patch_txm=True, with_sep=True),
            ("boot-sep", "boot-permissive"),
        )
        self.assertEqual(devicetree_plan("normal", with_sep=True), "normal-sep")
        self.assertEqual(devicetree_plan("normal"), "normal")
        self.assertEqual(devicetree_plan("restore"), "restore")
        with self.assertRaisesRegex(WorkflowError, "cannot combine"):
            normal_boot_plans(patch_txm=True, tfp0=True, with_sep=True)
        with self.assertRaises(WorkflowError):
            devicetree_plan("restore", with_sep=True)

    def test_live_sep_manifest_marks_the_selected_boot_set(self):
        fixture_context = self.make_boot_set(
            "normal", kernel_plan="boot-sep", with_sep=True
        )
        manifest = json.loads((self.work / "Ramdisk/liter8-boot.json").read_text())
        self.assertIs(manifest["withSep"], True)
        self.assertEqual(manifest["kernelPlan"], "boot-sep")
        self.assertEqual(validate_boot_set(fixture_context, "normal"), self.work / "Ramdisk")

    def test_live_sep_manifest_rejects_a_mismatched_kernel_plan(self):
        with self.assertRaisesRegex(WorkflowError, "selected together"):
            self.make_boot_set("normal", kernel_plan="boot-jit", with_sep=True)

    def test_boot_sequence_uses_only_firmware_in_the_identity(self):
        # The j171aap 23H30 erase identity has no SPTM/TXM, PMP or WCH, and its
        # profile says so. The absence alone is not enough any more.
        components = J171AAP_COMPONENTS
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
        for board, components, optional in (
            ("n104", n104, frozenset()),
            ("j171aap", J171AAP_COMPONENTS, J171AAP_OPTIONAL),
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
            **J171AAP_COMPONENTS,
            "StaticTrustCache": "Firmware/StaticTrustCache.im4p",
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

    def test_restore_boot_sequence_sends_ramdisk_before_devicetree(self):
        fixture_context = self.make_boot_set("restore")
        with (
            patch("device_boot.Context.load", return_value=fixture_context),
            patch("device_boot.require_executable", side_effect=["/custom/irecovery", "/tools/usbliter8ctl"]),
            patch("device_boot.run") as run_command,
            patch("device_boot.subprocess.run", return_value=type("Result", (), {"returncode": 0})()) as direct_command,
            patch("device_boot.time.sleep"),
            patch.dict(os.environ, {"LITER8_FW_ACTION": "boot-rd", "LITER8_IRECOVERY": "/custom/irecovery"}),
        ):
            # Progress is useful interactively but should not obscure the test
            # runner's own result stream.
            with redirect_stdout(io.StringIO()):
                boot_device()

        commands = [call.args[0] for call in run_command.call_args_list]
        ramdisk = ["/custom/irecovery", "-f", self.work / "Ramdisk/RestoreRamdisk.img4"]
        devicetree = ["/custom/irecovery", "-f", self.work / "Ramdisk/DeviceTree.img4"]
        self.assertLess(commands.index(ramdisk), commands.index(devicetree))
        self.assertEqual(
            direct_command.call_args_list[-1].args[0],
            ["/custom/irecovery", "-c", "bootx"],
        )

    def make_boot_set(self, mode, *, kernel_plan=None, txm_plan=None, with_sep=False, components=None,
                      optional_firmware=frozenset()):
        staging = self.work / "boot-staging"
        staging.mkdir()
        if components is None:
            # The iPhone 11 identity: every passthrough image plus TXM.
            components = {name: name for name, _, _ in PASSTHROUGH_IMG4}
            components[
                "Ap,TrustedExecutionMonitor" if mode == "normal"
                else "Ap,RestoreTrustedExecutionMonitor"
            ] = "txm.im4p"
        names = {
            "iBSS.raw", "iBEC.img4", "DeviceTree.img4", "SEP.img4", "Kernelcache.img4",
            *(name for name, _, _ in selected_firmware_sequence(
                components, mode, optional_firmware=optional_firmware)),
        }
        if mode == "restore":
            names.add("RestoreRamdisk.img4")
        for name in names:
            (staging / name).write_bytes(f"fixture:{name}".encode())

        # The real Context has many operations, but the manifest boundary only
        # needs the selected profile and work root.
        fixture_context = type("FixtureContext", (), {
            "profile_id": "fixture-profile",
            "work": self.work,
            "components": components,
            "normal_boot_static_trust_cache": False,
            "optional_passthrough_firmware": optional_firmware,
        })()
        write_boot_manifest(
            fixture_context, staging, mode, kernel_plan=kernel_plan,
            txm_plan=txm_plan, with_sep=with_sep,
        )
        publish_directory(staging, self.work / "Ramdisk")
        return fixture_context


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


if __name__ == "__main__":
    unittest.main()
