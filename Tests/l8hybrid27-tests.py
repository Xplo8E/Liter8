#!/usr/bin/env python3
"""Host self-tests, source invariants, and iPhoneOS SDK build checks for l8hybrid27."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HYBRID_DIR = ROOT / "device/hybrid27fix"
COMMON_DIR = ROOT / "device/common"
SRC = HYBRID_DIR / "l8hybrid27.c"
BUILD_SH = HYBRID_DIR / "build.sh"
README = HYBRID_DIR / "README.md"
TOOLS_LDID = ROOT / "tools/ldid_macosx_arm64"


def c_str(val: str) -> str:
    return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'


def resolve_ios_sdk() -> str | None:
    env_sdk = os.environ.get("LITER8_IOS_SDK", "").strip()
    if env_sdk:
        return env_sdk if Path(env_sdk).is_dir() else None
    result = subprocess.run(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    sdk = result.stdout.strip()
    return sdk if sdk and Path(sdk).is_dir() else None


def resolve_ldid() -> str:
    if TOOLS_LDID.exists():
        try:
            probe = subprocess.run([str(TOOLS_LDID), "-v"], capture_output=True, text=True)
        except OSError:
            probe = None
        if probe is not None and "Link Identity Editor" in (probe.stdout + probe.stderr):
            return str(TOOLS_LDID)
    which_ldid = shutil.which("ldid")
    if which_ldid:
        return which_ldid
    raise RuntimeError("No working ldid binary found")


class L8Hybrid27Tests(unittest.TestCase):
    def test_01_build_sh_host_test_only_passes(self) -> None:
        self.assertTrue(os.access(BUILD_SH, os.X_OK), "build.sh must be executable")
        self.assertTrue(README.is_file(), "device/hybrid27fix/README.md must exist")

        syntax = subprocess.run(["sh", "-n", str(BUILD_SH)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        dylib = HYBRID_DIR / "l8hybrid27.dylib"
        existed_before = dylib.exists()

        res = subprocess.run(
            ["bash", str(BUILD_SH), "--host-test-only"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"build.sh --host-test-only failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        self.assertIn("PASS: all l8hybrid27 host tests passed", res.stdout)
        for expected_check in (
            "marker absent: product_type returns stock ENOENT",
            "marker absent: hw.mempath read returns stock ENOENT",
            "marker absent: IOConnectCallScalarMethod does not retry 5->4",
            "stock succeeds: product_type untouched",
            "product_type size query (oldp == NULL) -> len 11",
            "product_type short buffer -> ENOMEM + required len 11",
            "product_type full buffer -> iPhone12,5 + NUL",
            "custom product override N104 honored",
            "unchanged product override served from stat cache",
            "64-byte oversized product override falls back to iPhone12,5",
            "hw.mempath read-only synthesizes \"1\" (CTLTYPE_STRING)",
            "hw.mempath write (24A446 launchd path) succeeds",
            "unrelated sysctl preserves ENOENT untouched",
            "IOConnectCallScalarMethod AKS 5->4 retries once and succeeds",
            "IOConnectCallMethod AKS service-conforms 5->4 retries and succeeds",
            "IOConnectCallMethod 22H390 mode 5->4->3 succeeds",
            "IOConnectCallScalarMethod 22H390 mode 5->4->3 preserves outputCnt",
            "AKS all counts rejected returns kIOReturnBadArgument (bounded)",
            "non-AKS client is NOT retried",
            "inputCnt == 6 is NOT retried",
            "non-kIOReturnBadArgument error is NOT retried",
            "IOMFB SwapEnd struct 0x6e0->0x514 translates and succeeds",
            "IOMFB SwapEnd via IOConnectCallMethod (service-conforms) succeeds",
            "IOMFB SwapEnd non-IOMFB client is NOT retried",
            "IOMFB SwapEnd wrong size (0x400) is NOT retried",
            "dlopen missing donor falls back to stock",
            "dlopen donor missing HEVC symbol closes handle and falls back",
            "dlopen donor missing AVC symbol closes handle and falls back",
            "dlopen RTLD_NOLOAD returns donor without running registration",
            "dlopen valid donor redirects with RTLD_NOW and registers once",
            "dlopen repeat call reuses donor without re-registering",
            "unrelated dlopen passes through without donor touch",
            "NULL dlopen passes through without donor touch",
            "solo scrub: exact self unsets DYLD_INSERT_LIBRARIES",
            "solo scrub: duplicate self with empty segments unsets",
            "solo scrub: preserves other entries when lhook absent",
            "solo scrub: leaves co-loaded lhook untouched",
            "solo scrub: leaves co-loaded lhook.dylib untouched",
            "solo scrub: leaves prefix lookalike untouched",
            "solo scrub: leaves absent/empty untouched",
            "solo scrub: leaves oversized value untouched",
            "solo scrub: find_env_value returns last matching entry",
            "marker removed: dlopen stock pass-through",
            "marker removed: IOMFB SwapEnd stock pass-through",
        ):
            self.assertIn(expected_check, res.stdout)

        if not existed_before:
            self.assertFalse(
                dylib.exists(),
                "--host-test-only must not create device/hybrid27fix/l8hybrid27.dylib",
            )

    def test_02_source_invariants(self) -> None:
        src_text = SRC.read_text()
        no_comments = re.sub(r"/\*.*?\*/", "", src_text, flags=re.DOTALL)
        no_comments = re.sub(r"//.*", "", no_comments)

        self.assertNotIn("MSHookFunction", no_comments)
        self.assertNotIn("EKHook", no_comments)
        self.assertNotIn("Foundation.h", no_comments)
        self.assertNotIn("@interface", no_comments)
        self.assertNotIn("@implementation", no_comments)
        self.assertNotIn("vm_protect", no_comments)
        self.assertNotIn("dynamic_lookup", no_comments)

        self.assertIn("DYLD_INTERPOSE", no_comments)
        self.assertIn("__DATA,__interpose", no_comments)
        self.assertIn("l8_jbroot.h", no_comments)
        self.assertIn("l8_jbroot_discover", no_comments)
        self.assertIn('".liter8-hybrid27"', no_comments)
        self.assertIn('"/usr/lib/.liter8-hybrid27-pid1"', no_comments)
        self.assertIn('".liter8-hybrid27-product"', no_comments)
        self.assertNotIn('"/private/var/jb/.liter8-hybrid27"', no_comments)
        self.assertNotIn('"/private/var/jb/.liter8-hybrid27-product"', no_comments)
        self.assertIn('"iPhone12,5"', no_comments)
        self.assertIn('"hw.jetsam_properties_product_type"', no_comments)
        self.assertIn('"hw.mempath"', no_comments)
        self.assertIn('"AppleKeyStore"', no_comments)
        self.assertIn('"AppleKeyStoreUserClient"', no_comments)
        self.assertIn('"IOMobileFramebuffer"', no_comments)
        self.assertIn('"IOMobileFramebufferUserClient"', no_comments)
        self.assertNotIn('"AHSFirmwareReadyNotifier"', no_comments)
        self.assertNotIn("IOServiceMatching", no_comments)
        self.assertIn('"/System/Library/VideoCodecs/ave.videoencoder"', no_comments)
        self.assertIn(
            '"/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder"',
            no_comments,
        )
        self.assertIn('"H264H9EncoderRegister"', no_comments)
        self.assertIn('"H9EncoderRegister"', no_comments)
        self.assertIn("DYLD_INTERPOSE(l8_dlopen, dlopen)", no_comments)
        self.assertIn("_NSGetEnviron", no_comments)
        self.assertIn("l8hybrid27_scrub_solo_env", no_comments)

        # Test override env vars must only appear inside LITER8_HYBRID27_TEST blocks.
        parts = no_comments.split("#ifdef LITER8_HYBRID27_TEST")
        self.assertGreaterEqual(len(parts), 2)
        self.assertNotIn("LITER8_HYBRID27_MARKER_PATH", parts[0])
        self.assertNotIn("LITER8_HYBRID27_PRODUCT_PATH", parts[0])
        self.assertNotIn("LITER8_HYBRID27_AVE_DONOR_PATH", parts[0])
        if "#else" in parts[1]:
            prod_mid = parts[1].split("#else", 1)[1]
            self.assertNotIn("LITER8_HYBRID27_MARKER_PATH", prod_mid)
            self.assertNotIn("LITER8_HYBRID27_PRODUCT_PATH", prod_mid)
            self.assertNotIn("LITER8_HYBRID27_AVE_DONOR_PATH", prod_mid)

    def test_03_ios_sdk_build_and_signature(self) -> None:
        sdk = resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable (set LITER8_IOS_SDK or install Xcode)")

        with tempfile.TemporaryDirectory(prefix="l8-hybrid27-sdk-") as tmp:
            stage = Path(tmp)
            stage_fix = stage / "device/hybrid27fix"
            stage_common = stage / "device/common"
            stage_tools = stage / "tools"
            stage_fix.mkdir(parents=True)
            stage_tools.mkdir(parents=True)
            shutil.copytree(COMMON_DIR, stage_common)

            for item in HYBRID_DIR.iterdir():
                if item.name.endswith(".dylib"):
                    continue
                shutil.copy2(item, stage_fix / item.name)
            if TOOLS_LDID.exists():
                shutil.copy2(TOOLS_LDID, stage_tools / TOOLS_LDID.name)

            build_res = subprocess.run(
                ["bash", str(stage_fix / "build.sh")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                build_res.returncode,
                0,
                f"build.sh failed:\nSTDOUT:\n{build_res.stdout}\nSTDERR:\n{build_res.stderr}",
            )

            built = stage_fix / "l8hybrid27.dylib"
            self.assertTrue(built.is_file(), "build.sh did not produce l8hybrid27.dylib")

            archs = subprocess.check_output(["lipo", "-archs", str(built)], text=True).split()
            self.assertEqual(sorted(archs), ["arm64", "arm64e"])

            cs_dv = subprocess.run(
                ["codesign", "-dv", str(built)], capture_output=True, text=True
            )
            cs_text = cs_dv.stdout + cs_dv.stderr
            self.assertEqual(cs_dv.returncode, 0, cs_text)
            self.assertIn("flags=0x2(adhoc)", cs_text)
            self.assertIn("Identifier=com.liter8.l8hybrid27", cs_text)

            cs_v = subprocess.run(
                ["codesign", "-v", str(built)], capture_output=True, text=True
            )
            self.assertEqual(cs_v.returncode, 0, cs_v.stdout + cs_v.stderr)

            all_strings = subprocess.check_output(["strings", "-a", str(built)], text=True)
            self.assertNotIn("LITER8_HYBRID27_MARKER_PATH", all_strings)
            self.assertNotIn("LITER8_HYBRID27_PRODUCT_PATH", all_strings)
            self.assertNotIn("LITER8_HYBRID27_AVE_DONOR_PATH", all_strings)
            self.assertNotIn("LITER8_HYBRID27_TEST", all_strings)
            self.assertNotIn("/private/var/jb/.liter8-hybrid27", all_strings)
            self.assertNotIn("/private/var/jb/.liter8-hybrid27-product", all_strings)

            ldid = resolve_ldid()
            for arch in ("arm64", "arm64e"):
                slice_path = stage / f"l8hybrid27.{arch}.dylib"
                subprocess.run(
                    ["lipo", "-thin", arch, str(built), "-output", str(slice_path)],
                    check=True,
                )
                ent_raw = subprocess.check_output([ldid, "-e", str(slice_path)], text=True)
                self.assertEqual(ent_raw.strip(), "")

                install_lines = subprocess.check_output(
                    ["otool", "-arch", arch, "-D", str(built)], text=True
                ).splitlines()
                self.assertEqual(install_lines[-1].strip(), "/usr/lib/l8hybrid27.dylib")

                linked = subprocess.check_output(
                    ["otool", "-arch", arch, "-L", str(built)], text=True
                )
                self.assertIn("/System/Library/Frameworks/IOKit.framework/", linked)
                self.assertIn("/usr/lib/libSystem.B.dylib", linked)
                for forbidden_fw in ("Foundation", "UIKit", "CoreFoundation", "libobjc"):
                    self.assertNotIn(forbidden_fw, linked)

                load_cmds = subprocess.check_output(
                    ["otool", "-arch", arch, "-l", str(built)], text=True
                )
                self.assertIn("sectname __interpose", load_cmds)

                sym_meta = subprocess.check_output(
                    ["nm", "-arch", arch, "-m", str(built)], text=True
                )
                self.assertNotIn("dynamically looked up", sym_meta)

                imports = set(
                    subprocess.check_output(
                        ["nm", "-arch", arch, "-u", str(built)], text=True
                    ).splitlines()
                )
                for forbidden_imp in ("_getenv", "_MSHookFunction", "_EKHook", "_vm_protect", "_mach_vm_protect"):
                    self.assertNotIn(forbidden_imp, imports)

    def test_04_dynamic_jbroot_discovery(self) -> None:
        harness_c = r'''
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "l8hybrid27.c"

static int g_dyn_failures = 0;
static void dyn_check(const char *label, bool cond)
{
    printf("%-68s %s\n", label, cond ? "ok" : "FAIL");
    if (!cond) {
        g_dyn_failures++;
    }
}

static int dyn_mock_sysctl(const char *name, void *oldp, size_t *oldlenp,
                           void *newp, size_t newlen)
{
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

static kern_return_t dyn_mock_scalar(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    uint64_t *output, uint32_t *outputCnt)
{
    (void)connection; (void)selector; (void)input; (void)output; (void)outputCnt;
    if (inputCnt == 4u) {
        return KERN_SUCCESS;
    }
    return kIOReturnBadArgument;
}

static boolean_t dyn_mock_conforms(io_object_t object, const io_name_t className)
{
    return object == 0x101u && strcmp(className, "AppleKeyStoreUserClient") == 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        return 2;
    }
    l8_test_stock_sysctlbyname = dyn_mock_sysctl;
    l8_test_stock_IOConnectCallScalarMethod = dyn_mock_scalar;
    l8_test_stock_IOObjectConformsTo = dyn_mock_conforms;

    char path_buf[L8_JBROOT_SCRATCH_MAX];
    char val_buf[128];
    size_t vlen = sizeof(val_buf);
    uint64_t scalars[5] = { 1, 0, 0, 0, 0 };

    if (strcmp(argv[1], "roothide") == 0) {
        dyn_check("roothide marker path resolves dynamically",
                  l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) &&
                  strcmp(path_buf, TEST_RH_MARKER) == 0);
        dyn_check("roothide product path resolves dynamically",
                  l8hybrid27_resolve_product_path(path_buf, sizeof(path_buf)) &&
                  strcmp(path_buf, TEST_RH_PRODUCT) == 0);

        vlen = sizeof(val_buf);
        int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", val_buf, &vlen, NULL, 0);
        dyn_check("roothide marker enables custom product override",
                  rc == 0 && strcmp(val_buf, "N104_RH") == 0);

        kern_return_t krc = l8_IOConnectCallScalarMethod(
            0x101u, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
        dyn_check("roothide marker enables AKS 5->4 retry", krc == KERN_SUCCESS);
        return g_dyn_failures ? 1 : 0;
    }

    if (strcmp(argv[1], "roothide_cache") == 0) {
        g_test_use_fake_clock = true;
        g_test_fake_now_ns = 1000000000ULL;
        g_jbroot_discover_calls = 0;

        dyn_check("jbroot cache miss calls discover once",
                  l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) &&
                  strcmp(path_buf, TEST_RH_MARKER) == 0 &&
                  g_jbroot_discover_calls == 1);

        g_test_fake_now_ns += 1000000000ULL;
        for (int i = 0; i < 10; i++) {
            if (!l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) ||
                strcmp(path_buf, TEST_RH_MARKER) != 0) {
                dyn_check("jbroot cache hit returns cached marker path", false);
                return 1;
            }
        }
        dyn_check("jbroot cache reuses path across repeated calls",
                  g_jbroot_discover_calls == 1);

        g_test_fake_now_ns = 1000000000ULL + L8HYBRID27_JBROOT_CACHE_TTL_NS;
        dyn_check("jbroot cache expires after TTL and rediscovers",
                  l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) &&
                  strcmp(path_buf, TEST_RH_MARKER) == 0 &&
                  g_jbroot_discover_calls == 2);
        return g_dyn_failures ? 1 : 0;
    }

    if (strcmp(argv[1], "roothide_unarmed") == 0) {
        dyn_check("roothide path resolves even when marker file absent",
                  l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) &&
                  strcmp(path_buf, TEST_RH_MARKER) == 0);
        errno = 0;
        vlen = sizeof(val_buf);
        int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", val_buf, &vlen, NULL, 0);
        dyn_check("roothide without marker returns ENOENT", rc == -1 && errno == ENOENT);
        return g_dyn_failures ? 1 : 0;
    }

    if (strcmp(argv[1], "rootless") == 0) {
        dyn_check("rootless fallback resolves <var_jb>/.liter8-hybrid27",
                  l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) &&
                  strcmp(path_buf, TEST_RL_MARKER) == 0);
        vlen = sizeof(val_buf);
        int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", val_buf, &vlen, NULL, 0);
        dyn_check("rootless marker enables custom product override",
                  rc == 0 && strcmp(val_buf, "N104_RL") == 0);
        return g_dyn_failures ? 1 : 0;
    }

    if (strcmp(argv[1], "fail_eexist") == 0) {
        errno = 0;
        dyn_check("mixed/duplicate root fails resolve_marker_path with EEXIST",
                  !l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) && errno == EEXIST);
        errno = 0;
        dyn_check("mixed/duplicate root fails resolve_product_path with EEXIST",
                  !l8hybrid27_resolve_product_path(path_buf, sizeof(path_buf)) && errno == EEXIST);
        errno = 0;
        vlen = sizeof(val_buf);
        int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", val_buf, &vlen, NULL, 0);
        dyn_check("mixed/duplicate root fails closed with stock ENOENT",
                  rc == -1 && errno == ENOENT);
        return g_dyn_failures ? 1 : 0;
    }

    if (strcmp(argv[1], "fail_enoent") == 0) {
        errno = 0;
        dyn_check("invalid/absent/symlink/non-root fails resolve_marker_path (ENOENT)",
                  !l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) && errno == ENOENT);
        errno = 0;
        vlen = sizeof(val_buf);
        int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", val_buf, &vlen, NULL, 0);
        dyn_check("invalid/absent/symlink/non-root returns stock ENOENT",
                  rc == -1 && errno == ENOENT);
        return g_dyn_failures ? 1 : 0;
    }

    if (strcmp(argv[1], "sys_only_enoent") == 0) {
        errno = 0;
        dyn_check("absent root leaves resolve_marker_path ENOENT",
                  !l8hybrid27_resolve_marker_path(path_buf, sizeof(path_buf)) && errno == ENOENT);
        vlen = sizeof(val_buf);
        int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", val_buf, &vlen, NULL, 0);
        dyn_check("sys pid1 marker works during ENOENT before Data mounts",
                  rc == 0 && strcmp(val_buf, "iPhone12,5") == 0);
        return g_dyn_failures ? 1 : 0;
    }

    return 2;
}
'''
        with tempfile.TemporaryDirectory(prefix="l8-hybrid27-dyn-") as tmp:
            work = Path(tmp).resolve()
            var_jb = work / "var/jb"
            apps_dir = work / "apps"
            apps_dir.mkdir(parents=True)
            var_jb.parent.mkdir(parents=True)

            rh1 = apps_dir / ".jbroot-A1B2C3D4E5F60710"
            rh2 = apps_dir / ".jbroot-1122334455667700"
            rh_bad = apps_dir / ".jbroot-A1B2C3D4E5F60711"
            rh1_marker = rh1 / ".liter8-hybrid27"
            rh1_product = rh1 / ".liter8-hybrid27-product"
            rl_marker = var_jb / ".liter8-hybrid27"
            rl_product = var_jb / ".liter8-hybrid27-product"

            c_file = work / "dyn_test.c"
            c_file.write_text(harness_c, encoding="utf-8")
            bin_skip_uid = work / "dyn_test_skip_uid"
            base_flags = [
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-O2",
                "-DLITER8_HYBRID27_TEST",
                "-DLITER8_HYBRID27_NO_MAIN",
                "-I", str(HYBRID_DIR),
                "-I", str(COMMON_DIR),
                f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
                f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
                f"-DTEST_RH_MARKER={c_str(str(rh1_marker))}",
                f"-DTEST_RH_PRODUCT={c_str(str(rh1_product))}",
                f"-DTEST_RL_MARKER={c_str(str(rl_marker))}",
            ]
            subprocess.run(
                ["xcrun", "clang", *base_flags, "-DL8_JBROOT_SKIP_UID_CHECK", str(c_file), "-o", str(bin_skip_uid)],
                check=True,
            )

            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in (
                    "LITER8_HYBRID27_MARKER_PATH",
                    "LITER8_HYBRID27_PRODUCT_PATH",
                    "LITER8_HYBRID27_SYS_MARKER_PATH",
                )
            }

            def run_case(exe: Path, mode: str, env: dict[str, str] | None = None) -> None:
                res = subprocess.run(
                    [str(exe), mode],
                    env=clean_env if env is None else env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{mode} failed:\n{res.stdout}\n{res.stderr}")

            # 1. Absent root fails closed; sys marker still activates during early-boot ENOENT
            run_case(bin_skip_uid, "fail_enoent")
            early_sys = work / "early_sys_pid1"
            early_sys.write_text("1\n", encoding="utf-8")
            early_sys.chmod(0o644)
            run_case(
                bin_skip_uid,
                "sys_only_enoent",
                env={**clean_env, "LITER8_HYBRID27_SYS_MARKER_PATH": str(early_sys)},
            )
            early_sys.unlink()

            # 2. RootHide dir without marker stays dormant
            rh1.mkdir()
            run_case(bin_skip_uid, "roothide_unarmed")

            # 3. RootHide dir with marker + product override works (with no var/jb)
            rh1_marker.write_text("1\n", encoding="utf-8")
            rh1_marker.chmod(0o644)
            rh1_product.write_text("N104_RH\n", encoding="utf-8")
            rh1_product.chmod(0o644)
            run_case(bin_skip_uid, "roothide")
            run_case(bin_skip_uid, "roothide_cache")

            # 4. Mixed-mode (var/jb + .jbroot-*) fails closed with EEXIST even if sys marker is set
            var_jb.mkdir()
            rl_marker.write_text("1\n", encoding="utf-8")
            rl_marker.chmod(0o644)
            sys_marker = work / "sys_pid1"
            sys_marker.write_text("1\n", encoding="utf-8")
            sys_marker.chmod(0o644)
            run_case(
                bin_skip_uid,
                "fail_eexist",
                env={**clean_env, "LITER8_HYBRID27_SYS_MARKER_PATH": str(sys_marker)},
            )
            shutil.rmtree(var_jb)

            # 5. Duplicate valid .jbroot-* fails closed with EEXIST
            rh2.mkdir()
            (rh2 / ".liter8-hybrid27").write_text("1\n", encoding="utf-8")
            run_case(bin_skip_uid, "fail_eexist")
            shutil.rmtree(rh2)
            shutil.rmtree(rh1)

            # 6. Rootless /private/var/jb fallback via l8_jbroot_discover
            var_jb.mkdir()
            rl_marker.write_text("1\n", encoding="utf-8")
            rl_marker.chmod(0o644)
            rl_product.write_text("N104_RL\n", encoding="utf-8")
            rl_product.chmod(0o644)
            run_case(bin_skip_uid, "rootless")
            shutil.rmtree(var_jb)

            # 7. Invalid XOR checksum .jbroot-* refused
            rh_bad.mkdir()
            (rh_bad / ".liter8-hybrid27").write_text("1\n", encoding="utf-8")
            (rh_bad / ".liter8-hybrid27").chmod(0o644)
            run_case(bin_skip_uid, "fail_enoent")
            shutil.rmtree(rh_bad)

            # 8. Symlink .jbroot-* refused
            target_dir = work / "real_target"
            target_dir.mkdir()
            (target_dir / ".liter8-hybrid27").write_text("1\n", encoding="utf-8")
            (target_dir / ".liter8-hybrid27").chmod(0o644)
            rh1.symlink_to(target_dir)
            run_case(bin_skip_uid, "fail_enoent")
            rh1.unlink()

            # 9. Non-root UID .jbroot-* refused when compiled without L8_JBROOT_SKIP_UID_CHECK
            if os.geteuid() != 0:
                bin_strict_uid = work / "dyn_test_strict_uid"
                subprocess.run(
                    ["xcrun", "clang", *base_flags, str(c_file), "-o", str(bin_strict_uid)],
                    check=True,
                )
                rh1.mkdir()
                rh1_marker.write_text("1\n", encoding="utf-8")
                rh1_marker.chmod(0o644)
                run_case(bin_strict_uid, "fail_enoent")


if __name__ == "__main__":
    unittest.main(verbosity=2)
