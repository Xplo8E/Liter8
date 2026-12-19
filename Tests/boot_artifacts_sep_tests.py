#!/usr/bin/env python3
"""Unit tests for opt-in --with-sep normal-boot orchestration in boot_artifacts."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

from boot_artifacts import (  # noqa: E402
    PASSTHROUGH_IMG4,
    build_normal_boot,
    devicetree_plan,
    normal_boot_plans,
    write_boot_manifest,
)
from liter8_workflow import WorkflowError  # noqa: E402


class _FakeContext:
    def __init__(self, work: Path, source: Path, components: dict[str, str]):
        self.profile_id = "fixture-profile"
        self.work = work
        self.state = work
        self.source = source
        self.liter8 = Path("/usr/bin/true")
        self.components = components
        self.normal_ibss_additional_plans = ()
        self.restore_ibss_additional_plans = ()
        self.normal_boot_static_trust_cache = False
        self.optional_passthrough_firmware = frozenset()
        self.normal_boot_arguments = "-v"
        self.restore_boot_arguments = "-v rd=md0"
        self.apply_calls: list[tuple[str, str, str]] = []

    def component(self, name: str, *, in_cfw: bool = False) -> Path:
        return self.source / self.components[name]

    def extract_im4p(self, _original: Path, output: Path) -> None:
        Path(output).write_bytes(b"raw")

    def repack_im4p(self, _original: Path, _payload: Path, output: Path) -> None:
        Path(output).write_bytes(b"repacked")

    def apply(self, component: str, plan: str, target: Path, **_kwargs) -> None:
        self.apply_calls.append((component, plan, Path(target).name))


class BootArtifactsSEPTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.work = self.root / "work"
        self.source = self.root / "source"
        self.work.mkdir()
        self.source.mkdir()

    def tearDown(self):
        self._temp.cleanup()

    def _build_context(self) -> _FakeContext:
        components = {
            "iBSS": "Firmware/dfu/iBSS.im4p",
            "iBEC": "Firmware/dfu/iBEC.im4p",
            "LLB": "Firmware/all_flash/LLB.im4p",
            "iBoot": "Firmware/all_flash/iBoot.im4p",
            "DeviceTree": "Firmware/all_flash/DeviceTree.im4p",
            "KernelCache": "kernelcache.release",
            "Ap,SecurePageTableMonitor": "Firmware/sptm.im4p",
            "Ap,TrustedExecutionMonitor": "Firmware/txm.im4p",
        }
        for component, _, _ in PASSTHROUGH_IMG4:
            if component != "StaticTrustCache":
                components.setdefault(component, f"Firmware/{component}.im4p")
        for relative in components.values():
            path = self.source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"fixture:{relative}".encode())
        return _FakeContext(self.work, self.source, components)

    def test_normal_boot_plans_with_sep_and_defaults(self):
        self.assertEqual(normal_boot_plans(patch_txm=True), ("boot-jit", "boot-permissive"))
        self.assertEqual(normal_boot_plans(patch_txm=False), ("boot-jit", None))
        self.assertEqual(
            normal_boot_plans(patch_txm=True, tfp0=True),
            ("boot-tfp0", "boot-permissive"),
        )
        self.assertEqual(
            normal_boot_plans(patch_txm=True, with_sep=True),
            ("boot-sep", "boot-permissive"),
        )
        self.assertEqual(
            normal_boot_plans(patch_txm=False, with_sep=True),
            ("boot-sep", None),
        )

    def test_normal_boot_plans_combines_tfp0_and_with_sep(self):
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
        self.assertEqual(devicetree_plan("normal", with_sep=False), "normal")
        self.assertEqual(devicetree_plan("normal", with_sep=True), "normal-sep")
        self.assertEqual(
            devicetree_plan("normal", with_sep=True, hybrid_ios27=True),
            "normal-hybrid-sep",
        )
        self.assertEqual(devicetree_plan("restore"), "restore")
        with self.assertRaisesRegex(WorkflowError, "LITER8_WITH_SEP=1"):
            devicetree_plan("normal", with_sep=False, hybrid_ios27=True)
        with self.assertRaisesRegex(WorkflowError, "restore boot does not support --with-sep"):
            devicetree_plan("restore", with_sep=True)
        with self.assertRaisesRegex(WorkflowError, "restore boot does not support --hybrid-ios27"):
            devicetree_plan("restore", hybrid_ios27=True)
        with self.assertRaisesRegex(WorkflowError, "unsupported boot mode"):
            devicetree_plan("invalid")

    def test_build_normal_boot_default_omits_with_sep(self):
        context = self._build_context()
        ticket = self.work / "apticket.im4m"
        ticket.write_bytes(b"\x30\x06\x16\x04IM4M")

        def fake_create(_ctx, _im4p, _ticket, output, *, fourcc=None):
            Path(output).write_bytes(f"img4:{fourcc or ''}".encode())

        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4", side_effect=fake_create),
            patch.dict(
                os.environ,
                {"LITER8_AP_TICKET": str(ticket), "LITER8_WITH_SEP": "0"},
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        self.assertIn(("devicetree", "normal", ".DeviceTree.im4p"), context.apply_calls)
        self.assertIn(("kernel", "boot-jit", ".Kernelcache.im4p"), context.apply_calls)
        manifest = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest["kernelPlan"], "boot-jit")
        self.assertNotIn("withSep", manifest)

    def test_build_normal_boot_with_sep_uses_sep_plans_and_records_manifest(self):
        context = self._build_context()
        ticket = self.work / "apticket.im4m"
        ticket.write_bytes(b"\x30\x06\x16\x04IM4M")

        def fake_create(_ctx, _im4p, _ticket, output, *, fourcc=None):
            Path(output).write_bytes(f"img4:{fourcc or ''}".encode())

        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4", side_effect=fake_create),
            patch.dict(
                os.environ,
                {"LITER8_AP_TICKET": str(ticket), "LITER8_WITH_SEP": "1"},
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        self.assertIn(("devicetree", "normal-sep", ".DeviceTree.im4p"), context.apply_calls)
        self.assertIn(("kernel", "boot-sep", ".Kernelcache.im4p"), context.apply_calls)
        manifest = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["kernelPlan"], "boot-sep")
        self.assertIs(manifest["withSep"], True)

    def test_build_normal_boot_fresh_ticket_with_sep(self):
        context = self._build_context()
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
        self.assertIn(("devicetree", "normal-sep", ".DeviceTree.im4p"), context.apply_calls)
        self.assertIn(("kernel", "boot-sep", ".Kernelcache.im4p"), context.apply_calls)
        manifest = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest["schema"], 2)
        self.assertEqual(manifest["kernelPlan"], "boot-sep")
        self.assertIs(manifest["withSep"], True)

    def test_build_normal_boot_combines_with_sep_and_tfp0(self):
        context = self._build_context()
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4") as mock_create,
            patch.dict(
                os.environ,
                {
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_WITH_SEP": "1",
                    "LITER8_TFP0": "1",
                },
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        mock_create.assert_not_called()
        self.assertIn(("devicetree", "normal-sep", ".DeviceTree.im4p"), context.apply_calls)
        self.assertIn(("kernel", "boot-sep-tfp0", ".Kernelcache.im4p"), context.apply_calls)
        manifest = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest["schema"], 2)
        self.assertEqual(manifest["kernelPlan"], "boot-sep-tfp0")
        self.assertIs(manifest["withSep"], True)

    def test_write_boot_manifest_rejects_with_sep_for_restore(self):
        context = self._build_context()
        staging = self.work / "staging"
        staging.mkdir()
        (staging / "iBSS.raw").write_bytes(b"ibss")
        with self.assertRaisesRegex(WorkflowError, "restore boot manifest"):
            write_boot_manifest(
                context,
                staging,
                "restore",
                with_sep=True,
                unsigned={"iBEC": "iBEC.im4p"},
                signed_from_source={},
            )

    def test_normal_boot_plans_hybrid_ios27_and_negative_guards(self):
        self.assertEqual(
            normal_boot_plans(patch_txm=True, with_sep=True, hybrid_ios27=True),
            ("boot-hybrid-sep", "boot-permissive"),
        )
        self.assertEqual(
            normal_boot_plans(patch_txm=False, with_sep=True, hybrid_ios27=True),
            ("boot-hybrid-sep", None),
        )
        with self.assertRaisesRegex(WorkflowError, "LITER8_WITH_SEP=1"):
            normal_boot_plans(patch_txm=False, with_sep=False, hybrid_ios27=True)
        with self.assertRaisesRegex(WorkflowError, "LITER8_TFP0=1"):
            normal_boot_plans(
                patch_txm=False, with_sep=True, tfp0=True, hybrid_ios27=True
            )

    def test_build_normal_boot_hybrid_ios27_selects_plan_and_records_manifest(self):
        context = self._build_context()
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch("boot_artifacts.create_img4") as mock_create,
            patch.dict(
                os.environ,
                {
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_WITH_SEP": "1",
                    "LITER8_HYBRID_IOS27": "1",
                },
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        mock_create.assert_not_called()
        self.assertIn(("devicetree", "normal-hybrid-sep", ".DeviceTree.im4p"), context.apply_calls)
        self.assertIn(("kernel", "boot-hybrid-sep", ".Kernelcache.im4p"), context.apply_calls)
        manifest = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest["schema"], 2)
        self.assertEqual(manifest["kernelPlan"], "boot-hybrid-sep")
        self.assertIs(manifest["withSep"], True)
        self.assertIs(manifest["hybridIos27"], True)

    def test_build_normal_boot_hybrid_ios27_zero_preserves_sep_and_jit_plans(self):
        context_sep = self._build_context()
        with (
            patch("boot_artifacts.Context.load", return_value=context_sep),
            patch("boot_artifacts.create_img4"),
            patch.dict(
                os.environ,
                {
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_WITH_SEP": "1",
                    "LITER8_HYBRID_IOS27": "0",
                },
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        self.assertIn(("kernel", "boot-sep", ".Kernelcache.im4p"), context_sep.apply_calls)
        manifest_sep = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest_sep["kernelPlan"], "boot-sep")
        self.assertNotIn("hybridIos27", manifest_sep)

        context_jit = self._build_context()
        with (
            patch("boot_artifacts.Context.load", return_value=context_jit),
            patch("boot_artifacts.create_img4"),
            patch.dict(
                os.environ,
                {"LITER8_FRESH_TICKET": "1", "LITER8_HYBRID_IOS27": "0"},
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            build_normal_boot()

        self.assertIn(("kernel", "boot-jit", ".Kernelcache.im4p"), context_jit.apply_calls)
        manifest_jit = json.loads((self.work / "Ramdisk" / "liter8-boot.json").read_text())
        self.assertEqual(manifest_jit["kernelPlan"], "boot-jit")
        self.assertNotIn("hybridIos27", manifest_jit)

    def test_build_normal_boot_hybrid_ios27_fails_without_sep_or_with_tfp0(self):
        context = self._build_context()
        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch.dict(
                os.environ,
                {"LITER8_FRESH_TICKET": "1", "LITER8_HYBRID_IOS27": "1"},
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(WorkflowError, "LITER8_WITH_SEP=1"),
        ):
            build_normal_boot()

        with (
            patch("boot_artifacts.Context.load", return_value=context),
            patch.dict(
                os.environ,
                {
                    "LITER8_FRESH_TICKET": "1",
                    "LITER8_WITH_SEP": "1",
                    "LITER8_TFP0": "1",
                    "LITER8_HYBRID_IOS27": "1",
                },
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(WorkflowError, "LITER8_TFP0=1"),
        ):
            build_normal_boot()

    def test_write_boot_manifest_rejects_invalid_hybrid_ios27(self):
        context = self._build_context()
        staging = self.work / "staging"
        staging.mkdir()
        (staging / "iBSS.raw").write_bytes(b"ibss")
        with self.assertRaisesRegex(WorkflowError, "restore boot manifest cannot set hybridIos27"):
            write_boot_manifest(
                context,
                staging,
                "restore",
                hybrid_ios27=True,
                unsigned={"iBEC": "iBEC.im4p"},
                signed_from_source={},
            )
        with self.assertRaisesRegex(WorkflowError, "hybridIos27 boot manifest requires withSep"):
            write_boot_manifest(
                context,
                staging,
                "normal",
                with_sep=False,
                hybrid_ios27=True,
                unsigned={"iBEC": "iBEC.im4p"},
                signed_from_source={},
            )


if __name__ == "__main__":
    unittest.main()
