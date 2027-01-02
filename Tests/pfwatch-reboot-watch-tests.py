#!/usr/bin/env python3
"""Host behavioral, safety, source-invariant, and iOS SDK build tests for pfwatch reboot watch."""

import hashlib
import os
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHOTOFORCE_DIR = ROOT / "device/photoforce"
REBOOT_HDR = PHOTOFORCE_DIR / "pfwatch_reboot.h"
JETSAM_HDR = PHOTOFORCE_DIR / "pfwatch_jetsam.h"
PFWATCH_M = PHOTOFORCE_DIR / "pfwatch.m"
PFWATCH_ENT = PHOTOFORCE_DIR / "pfruntimeprobe.ent"
BUILD_SH = PHOTOFORCE_DIR / "build.sh"
TOOLS_LDID = ROOT / "tools/ldid_macosx_arm64"


def c_string_literal(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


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


HARNESS_C = r"""
#include "pfwatch_reboot.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int check_poll_gate(void) {
    pfwatch_reboot_state_t st = {0};
    pfwatch_reboot_status_t r1 = pfwatch_reboot_poll_at(&st, 1000000000ULL);
    if (r1 != PFWATCH_REBOOT_NONE || !st.has_polled || st.last_poll_ns != 1000000000ULL) {
        fprintf(stderr, "poll_at initial check failed: r=%d has_polled=%d last=%llu\n",
                r1, st.has_polled ? 1 : 0, (unsigned long long)st.last_poll_ns);
        return 10;
    }

    int fd = open(PFWATCH_REQUEST_PATH, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        fprintf(stderr, "failed to create request in poll_gate: %s\n", strerror(errno));
        return 11;
    }
    (void)write(fd, "1\n", 2);
    close(fd);

    pfwatch_reboot_status_t r_early =
        pfwatch_reboot_poll_at(&st, 1000000000ULL + (uint64_t)PFWATCH_REBOOT_POLL_NS - 1ULL);
    struct stat req_st;
    if (r_early != PFWATCH_REBOOT_NONE || lstat(PFWATCH_REQUEST_PATH, &req_st) != 0) {
        fprintf(stderr, "poll_at fired before 2s elapsed (r=%d)\n", r_early);
        return 12;
    }

    pfwatch_reboot_status_t r_back = pfwatch_reboot_poll_at(&st, 500000000ULL);
    if (r_back != PFWATCH_REBOOT_NONE || lstat(PFWATCH_REQUEST_PATH, &req_st) != 0) {
        fprintf(stderr, "poll_at fired on backward timestamp (r=%d)\n", r_back);
        return 13;
    }

    pfwatch_reboot_status_t r_due =
        pfwatch_reboot_poll_at(&st, 1000000000ULL + (uint64_t)PFWATCH_REBOOT_POLL_NS);
    if (r_due != PFWATCH_REBOOT_EXECUTED ||
        (lstat(PFWATCH_REQUEST_PATH, &req_st) == 0 || errno != ENOENT)) {
        fprintf(stderr, "poll_at did not execute when 2s elapsed (r=%d errno=%d)\n",
                r_due, errno);
        return 14;
    }

    /* Also exercise t0 == 0 edge case and clock_gettime-based poll_if_due. */
    pfwatch_reboot_state_t st_zero = {0};
    if (pfwatch_reboot_poll_at(&st_zero, 0ULL) != PFWATCH_REBOOT_NONE ||
        !st_zero.has_polled || st_zero.last_poll_ns != 0ULL) {
        fprintf(stderr, "poll_at t0=0 failed\n");
        return 15;
    }
    if (pfwatch_reboot_poll_at(&st_zero, (uint64_t)PFWATCH_REBOOT_POLL_NS - 1ULL) !=
        PFWATCH_REBOOT_NONE) {
        fprintf(stderr, "poll_at t0=0 fired early\n");
        return 16;
    }

    pfwatch_reboot_state_t st_live = {0};
    if (pfwatch_reboot_poll_if_due(&st_live) != PFWATCH_REBOOT_NONE || !st_live.has_polled) {
        fprintf(stderr, "poll_if_due initial failed\n");
        return 17;
    }
    if (pfwatch_reboot_poll_if_due(&st_live) != PFWATCH_REBOOT_NONE) {
        fprintf(stderr, "poll_if_due immediate repeat should skip\n");
        return 18;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: harness <check|check-with-lock|check-repeated|poll-gate|safe-log|strict-checks>\n");
        return 2;
    }

    if (strcmp(argv[1], "check") == 0) {
        pfwatch_reboot_state_t state = {0};
        pfwatch_reboot_status_t st = pfwatch_reboot_check_once(&state);
        printf("STATUS=%d\n", (int)st);
        return 0;
    }

    if (strcmp(argv[1], "check-with-lock") == 0) {
        if (argc < 3) return 2;
        int lock_fd = open(argv[2], O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (lock_fd < 0) return 3;
        pfwatch_reboot_state_t state = {0};
        pfwatch_reboot_status_t st = pfwatch_reboot_check_once(&state);
        close(lock_fd);
        printf("STATUS=%d\n", (int)st);
        return 0;
    }

    if (strcmp(argv[1], "check-repeated") == 0) {
        if (argc < 3) return 2;
        int count = atoi(argv[2]);
        pfwatch_reboot_state_t state = {0};
        for (int i = 0; i < count; i++) {
            pfwatch_reboot_status_t st = pfwatch_reboot_check_once(&state);
            printf("STATUS=%d\n", (int)st);
        }
        return 0;
    }

    if (strcmp(argv[1], "poll-gate") == 0) {
        int rc = check_poll_gate();
        printf("POLL_GATE=%d\n", rc);
        return rc;
    }

    if (strcmp(argv[1], "safe-log") == 0) {
        int fd = pfwatch_open_safe_log_fd();
        printf("LOG_FD=%d\n", fd);
        if (fd >= 0) close(fd);
        pfwatch_reboot_logf("[pfwatch] test-log-line\n");
        return 0;
    }

    if (strcmp(argv[1], "posterboard-log") == 0) {
        /* main's own PosterBoard log opener (rotation + O_NOFOLLOW), not the
         * strict reboot-log helper. Mirrors open_watch_log_fd() in pfwatch.m. */
        struct stat st;
        if (lstat(PFWATCH_LOG_PATH, &st) == 0) {
            if (!S_ISREG(st.st_mode)) { printf("LOG_FD=-1\n"); return 0; }
        }
        int fd = open(PFWATCH_LOG_PATH,
                      O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
                      S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        printf("LOG_FD=%d\n", fd);
        if (fd >= 0) {
            const char line[] = "[pfwatch] posterboard-log-line\n";
            pfwatch_write_all(fd, line, sizeof(line) - 1);
            close(fd);
        }
        return 0;
    }

    if (strcmp(argv[1], "strict-checks") == 0) {
        uint8_t expected[CC_SHA256_DIGEST_LENGTH];
        memset(expected, 0xaa, sizeof(expected));
        int pin_ok = pfwatch_reboot_read_pin(expected) ? 1 : 0;
        int bin_ok = pfwatch_reboot_verify_binary(expected) ? 1 : 0;
        int log_fd = pfwatch_open_safe_log_fd();
        if (log_fd >= 0) close(log_fd);
        printf("PIN_OK=%d BIN_OK=%d LOG_FD=%d\n", pin_ok, bin_ok, log_fd);
        return 0;
    }

    return 2;
}
"""


MOCK_L8REBOOT_C = r"""
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
    int req_exists = (access(MOCK_REQ_PATH, F_OK) == 0 || errno != ENOENT) ? 1 : 0;

    int leaked_fds = 0;
    for (int fd = 3; fd < 256; fd++) {
        if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) {
            leaked_fds++;
        }
    }

    int stdin_ok = (fcntl(STDIN_FILENO, F_GETFD) != -1) ? 1 : 0;
    int stdout_ok = (fcntl(STDOUT_FILENO, F_GETFD) != -1) ? 1 : 0;
    int stderr_ok = (fcntl(STDERR_FILENO, F_GETFD) != -1) ? 1 : 0;

    int env_count = 0;
    const char *env0 = "(none)";
    if (environ) {
        while (environ[env_count] != NULL) {
            if (env_count == 0) env0 = environ[0];
            env_count++;
        }
    }

    FILE *f = fopen(MOCK_EVIDENCE_PATH, "w");
    if (!f) return 99;
    fprintf(f, "argc=%d\n", argc);
    fprintf(f, "argv0=%s\n", (argc > 0 && argv[0]) ? argv[0] : "(null)");
    fprintf(f, "req_exists=%d\n", req_exists);
    fprintf(f, "leaked_fds=%d\n", leaked_fds);
    fprintf(f, "stdio=%d%d%d\n", stdin_ok, stdout_ok, stderr_ok);
    fprintf(f, "env_count=%d\n", env_count);
    fprintf(f, "env0=%s\n", env0);
    fclose(f);

#ifdef MOCK_SIGNAL
    raise(MOCK_SIGNAL);
#endif
    printf("mock l8reboot stdout exit=%d\n", MOCK_EXIT_CODE);
    fflush(stdout);
    return MOCK_EXIT_CODE;
}
"""

JETSAM_HARNESS_C = r"""
#include "pfwatch_jetsam.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_log[4096];
static size_t g_log_len;

static void harness_log(void *ctx, const char *fmt, ...) {
    (void)ctx;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(g_log + g_log_len, sizeof(g_log) - g_log_len, fmt, ap);
    va_end(ap);
    if (n > 0 && (size_t)n < sizeof(g_log) - g_log_len) {
        g_log_len += (size_t)n;
    }
}

static int dump_log(void) {
    printf("LOG=%s", g_log_len ? g_log : "(empty)");
    if (g_log_len && g_log[g_log_len - 1] != '\n') printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *cmd = argv[1];

    if (strcmp(cmd, "check") == 0) {
        pfwatch_jetsam_state_t st = {0};
        int r = pfwatch_jetsam_check_once(&st, harness_log, NULL);
        printf("RESULT=%d\n", r);
        dump_log();
        return 0;
    }

    if (strcmp(cmd, "check-repeated") == 0) {
        int count = argc > 2 ? atoi(argv[2]) : 3;
        pfwatch_jetsam_state_t st = {0};
        for (int i = 0; i < count; i++) {
            int r = pfwatch_jetsam_check_once(&st, harness_log, NULL);
            printf("RESULT=%d\n", r);
        }
        dump_log();
        return 0;
    }

    if (strcmp(cmd, "poll-gate") == 0) {
        pfwatch_jetsam_state_t st = {0};
        int r0 = pfwatch_jetsam_poll_if_due(&st, 1000000000ULL, true, harness_log, NULL);
        if (!st.has_polled || st.last_poll_ns != 1000000000ULL) {
            printf("GATE=stale-timestamp\n");
            return 20;
        }

        /* Rejection must still refresh the timestamp: no immediate re-run. */
        int r1 = pfwatch_jetsam_poll_if_due(&st, 1000000000ULL +
                                           (uint64_t)PFWATCH_JETSAM_POLL_INTERVAL_NS - 1ULL,
                                           false, harness_log, NULL);
        if (r1 != 0) {
            printf("GATE=ran-before-cooldown\n");
            return 21;
        }
        int r2 = pfwatch_jetsam_poll_if_due(&st, 500000000ULL, false, harness_log, NULL);
        if (r2 != 0) {
            printf("GATE=ran-on-backward-clock\n");
            return 22;
        }
        int r3 = pfwatch_jetsam_poll_if_due(&st, 1000000000ULL +
                                           (uint64_t)PFWATCH_JETSAM_POLL_INTERVAL_NS,
                                           false, harness_log, NULL);
        printf("GATE=ok r0=%d r3=%d\n", r0, r3);
        dump_log();
        return 0;
    }

    return 2;
}
"""


class PfwatchJetsamWatchTests(unittest.TestCase):
    """polls <jbroot>/etc/lhook.jetsam from a mobile-owned request file."""

    work_tmp: tempfile.TemporaryDirectory[str]
    work: Path
    req_dir: Path
    req_path: Path
    jbroot: Path
    config_path: Path
    harness: Path

    REAL_UID = 501
    JBROOT_NAME = ".jbroot-A1B2C3D4E5F60710"

    @classmethod
    def setUpClass(cls) -> None:
        cls.work_tmp = tempfile.TemporaryDirectory(prefix="pfwatch-jetsam-test-")
        cls.work = Path(cls.work_tmp.name)
        cls.req_dir = cls.work / "mobile"
        cls.req_dir.mkdir(mode=0o755)
        cls.req_path = cls.req_dir / ".liter8-jetsam-request"
        cls.jbroot = cls.work / "jbroot"
        cls.jbroot.mkdir(mode=0o755)
        cls.config_path = cls.jbroot / "etc" / "lhook.jetsam"
        # Real jbroot locations replace the whole path, so the rootless tree is a
        # mount point: tests that want it absent unmount it instead of deleting it.
        cls.apps_dir = cls.work / "apps"
        cls.jbroot_absent = cls.work / "no-jbroot"
        cls.jbroot_absent.mkdir(mode=0o755)

        harness_src = cls.work / "harness_jetsam.c"
        harness_src.write_text(JETSAM_HARNESS_C)
        cls.harness = cls.work / "harness_jetsam"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-I",
                str(PHOTOFORCE_DIR),
                f"-DPFWATCH_JETSAM_REQUEST_DIR={c_string_literal(str(cls.req_dir))}",
                f"-DPFWATCH_JETSAM_REQUEST_PATH={c_string_literal(str(cls.req_path))}",
                f"-DPFWATCH_JETSAM_MOBILE_UID={cls.REAL_UID}",
                "-DL8_JBROOT_SKIP_UID_CHECK",
                "-DLHOOK_JETSAM_SKIP_UID_CHECK",
                f"-DL8_JBROOT_VAR_JB_PATH={c_string_literal(str(cls.jbroot))}",
                f"-DL8_JBROOT_APPS_DIR={c_string_literal(str(cls.apps_dir))}",
                str(harness_src),
                "-o",
                str(cls.harness),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.req_dir.exists():
            cls.req_dir.chmod(0o755)
        cls.work_tmp.cleanup()

    def setUp(self) -> None:
        self.req_dir.chmod(0o755)
        for p in list(self.req_dir.iterdir()) + list(self.work.glob("extra_*")):
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            else:
                p.unlink()
        if self.config_path.parent.exists():
            shutil.rmtree(self.config_path.parent)

    def run_harness(self, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
        res = subprocess.run(
            [str(self.harness), *args], capture_output=True, text=True, timeout=timeout
        )
        self.assertEqual(res.returncode, 0, f"harness failed: {res.stdout}\n{res.stderr}")
        return res

    def results(self, stdout: str) -> list[int]:
        return [int(line.split("=", 1)[1]) for line in stdout.splitlines()
                if line.startswith("RESULT=")]

    def write_request(self, content: bytes, mode: int = 0o600) -> None:
        self.req_path.write_bytes(content)
        self.req_path.chmod(mode)

    def use_rootless(self) -> None:
        """Mount the rootless jbroot and unmount any roothide one."""
        if self.apps_dir.exists():
            shutil.rmtree(self.apps_dir)
        self.jbroot.mkdir(mode=0o755, exist_ok=True)
        self.jbroot_absent.rename(self.jbroot) if self.jbroot_absent.exists() else None

    def use_roothide(self) -> Path:
        """Mount one roothide jbroot and unmount the rootless one."""
        self.jbroot.rename(self.jbroot_absent)
        self.apps_dir.mkdir(mode=0o755, exist_ok=True)
        root = self.apps_dir / self.JBROOT_NAME
        root.mkdir(mode=0o755, exist_ok=True)
        return root

    def use_no_jbroot(self) -> None:
        if self.apps_dir.exists():
            shutil.rmtree(self.apps_dir)
        if self.jbroot.exists():
            self.jbroot.rename(self.jbroot_absent)

    def test_jetsam_01_valid_request_applied_rootless(self) -> None:
        self.use_rootless()
        self.write_request(b"3\n")
        res = self.run_harness("check")
        self.assertEqual(self.results(res.stdout), [1])
        self.assertFalse(self.req_path.exists(), "consumed request must be unlinked")
        self.assertEqual(self.config_path.read_text(), "3\n")
        self.assertEqual(stat.S_IMODE(self.config_path.stat().st_mode), 0o644)
        self.assertIn("applied multiplier 3", res.stdout)

    def test_jetsam_02_valid_request_applied_roothide(self) -> None:
        roothide_root = self.use_roothide()
        self.write_request(b"5\n")
        res = self.run_harness("check")
        self.assertEqual(self.results(res.stdout), [1])
        self.assertFalse(self.req_path.exists())
        written = roothide_root / "etc" / "lhook.jetsam"
        self.assertEqual(written.read_text(), "5\n")
        self.assertEqual(stat.S_IMODE(written.stat().st_mode), 0o644)
        self.assertFalse(self.config_path.exists(), "must not also write the rootless tree")

    def test_jetsam_03_numeric_forms(self) -> None:
        for raw, expect in ((b"1", "1\n"), (b"4", "4\n"), (b"2\n", "2\n")):
            with self.subTest(raw=raw):
                self.setUp()
                self.use_rootless()
                self.write_request(raw)
                res = self.run_harness("check")
                self.assertEqual(self.results(res.stdout), [1])
                self.assertEqual(self.config_path.read_text(), expect)

    def test_jetsam_04_symlink_and_dangling_not_unlinked(self) -> None:
        target = self.work / "extra_target"
        target.write_text("3\n")
        target.chmod(0o600)
        for link in (target, self.work / "extra_dangling"):
            with self.subTest(dangling=link != target):
                self.setUp()
                target.write_text("3\n")
                target.chmod(0o600)
                self.req_path.symlink_to(link)
                res = self.run_harness("check")
                self.assertEqual(self.results(res.stdout), [-1])
                self.assertTrue(self.req_path.is_symlink(), "symlink must NOT be unlinked")
                self.assertFalse(self.config_path.exists())
                self.assertEqual(target.read_text(), "3\n")
                self.assertIn("symlink", res.stdout)

    def test_jetsam_05_fifo_directory_hardlink_not_unlinked(self) -> None:
        os.mkfifo(self.req_path, 0o600)
        self.assertEqual(self.results(self.run_harness("check", timeout=20).stdout), [-1])
        self.assertTrue(self.req_path.exists(), "FIFO must not be unlinked")
        self.assertFalse(self.config_path.exists())

        self.setUp()
        self.req_path.mkdir(mode=0o755)
        res = self.run_harness("check-repeated", "3")
        self.assertEqual(self.results(res.stdout), [-1, -1, -1])
        self.assertTrue(self.req_path.is_dir(), "directory must not be unlinked")
        self.assertEqual(res.stdout.count("LOG="), 1)
        self.assertEqual(res.stdout.count("jetsam rejected:"), 1, "repeated code logged once")

        self.setUp()
        other = self.work / "extra_hardlink"
        self.write_request(b"3\n")
        os.link(self.req_path, other)
        self.assertEqual(self.results(self.run_harness("check").stdout), [-1])
        self.assertTrue(self.req_path.exists(), "hardlinked request must not be unlinked")
        self.assertTrue(other.exists())
        self.assertFalse(self.config_path.exists())

    def test_jetsam_06_bad_mode_and_owner_not_unlinked(self) -> None:
        for bad_mode in (0o666, 0o664):
            with self.subTest(mode=oct(bad_mode)):
                self.setUp()
                self.write_request(b"3\n", mode=bad_mode)
                self.assertEqual(self.results(self.run_harness("check").stdout), [-1])
                self.assertTrue(self.req_path.exists(), "writable request must not be unlinked")
                self.assertFalse(self.config_path.exists())

        # Exercise wrong-owner rejection unconditionally as non-root by compiling
        # a harness expecting a different mobile UID (REAL_UID + 1).
        wrong_uid_bin = self.work / "jetsam_harness_wrong_uid"
        harness_src = self.work / "harness_jetsam.c"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-I",
                str(PHOTOFORCE_DIR),
                f"-DPFWATCH_JETSAM_REQUEST_DIR={c_string_literal(str(self.req_dir))}",
                f"-DPFWATCH_JETSAM_REQUEST_PATH={c_string_literal(str(self.req_path))}",
                f"-DPFWATCH_JETSAM_MOBILE_UID={self.REAL_UID + 1}",
                "-DL8_JBROOT_SKIP_UID_CHECK",
                "-DLHOOK_JETSAM_SKIP_UID_CHECK",
                f"-DL8_JBROOT_VAR_JB_PATH={c_string_literal(str(self.jbroot))}",
                f"-DL8_JBROOT_APPS_DIR={c_string_literal(str(self.apps_dir))}",
                str(harness_src),
                "-o",
                str(wrong_uid_bin),
            ],
            check=True,
        )
        self.setUp()
        self.write_request(b"3\n")
        res = subprocess.run([str(wrong_uid_bin), "check"], capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.results(res.stdout), [-1])
        self.assertTrue(self.req_path.exists(), "wrong-owner request must not be unlinked")
        self.assertFalse(self.config_path.exists())
        self.assertIn("owner is not mobile", res.stdout)

    def test_jetsam_07_oversize_unlinked_and_rejected(self) -> None:
        self.write_request(b"333333333\n")
        res = self.run_harness("check")
        self.assertEqual(self.results(res.stdout), [-1])
        self.assertFalse(self.req_path.exists(), "oversized mobile-owned file is cleaned up")
        self.assertFalse(self.config_path.exists())
        self.assertIn("size out of range", res.stdout)

    def test_jetsam_08_malformed_content_unlinked_and_rejected(self) -> None:
        for raw in (b"0", b"6", b"2\n\n", b"2x", b"2\x00", b""):
            with self.subTest(raw=raw):
                self.setUp()
                self.write_request(raw)
                self.assertEqual(self.results(self.run_harness("check").stdout), [-1])
                self.assertFalse(self.req_path.exists(), "malformed request must be unlinked")
                self.assertFalse(self.config_path.exists())

    def test_jetsam_09_unlink_failure_never_writes_config(self) -> None:
        self.write_request(b"3\n")
        self.req_dir.chmod(0o555)
        try:
            res = self.run_harness("check-repeated", "3")
        finally:
            self.req_dir.chmod(0o755)
        if os.getuid() == 0:
            self.skipTest("root ignores directory write permission")
        self.assertEqual(self.results(res.stdout), [-1, -1, -1])
        self.assertTrue(self.req_path.exists())
        self.assertFalse(self.config_path.exists(), "config must NOT be written if unlink failed")
        self.assertEqual(res.stdout.count("jetsam rejected:"), 1)
        self.assertIn("failed to unlink request", res.stdout)

    def test_jetsam_09b_missing_jbroot_fails_closed(self) -> None:
        self.use_no_jbroot()
        self.write_request(b"3\n")
        res = self.run_harness("check")
        self.assertEqual(self.results(res.stdout), [-1])
        self.assertFalse(self.req_path.exists(), "request is consumed before jbroot discovery")
        self.assertFalse(self.config_path.exists())
        self.assertIn("jbroot discovery failed", res.stdout)

    def test_jetsam_10_poll_gate_single_monotonic_cooldown(self) -> None:
        res = self.run_harness("poll-gate")
        self.assertIn("GATE=ok", res.stdout)

    def test_jetsam_11_source_invariants(self) -> None:
        text = JETSAM_HDR.read_text()
        no_comments = re.sub(r"/\\*.*?\\*/", "", text, flags=re.DOTALL)
        no_comments = re.sub(r"//.*", "", no_comments)
        for banned in ("system(", "popen(", "execve(", "execl(", "execv(", "fork("):
            self.assertNotIn(banned, no_comments, f"pfwatch_jetsam.h must not call {banned}")
        for banned in ("Foundation", "@interface", "@implementation", "#import"):
            self.assertNotIn(banned, no_comments)
        self.assertIn('#include "../launchdhook/lhook_jetsam.h"', text)
        self.assertIn('#include "../common/l8_jbroot.h"', text)
        # Defining the syscall switch would pull the private memorystatus path in.
        self.assertNotIn("#define LHOOK_JETSAM_ENABLE_SYSCALL", no_comments)
        self.assertIn("PFWATCH_JETSAM_MOBILE_UID ((uid_t)501)", text)
        self.assertIsNone(
            re.search(r"posix_spawnattr|0x4[cC]|0x48", no_comments),
            "pfwatch_jetsam.h must carry no private struct offsets",
        )

        pfw_text = PFWATCH_M.read_text()
        self.assertEqual(pfw_text.count("pfwatch_jetsam_poll_if_due("), 1)
        match = re.search(r"struct kevent events\[(\d+)\]", pfw_text)
        if match is None:
            self.fail("pfwatch.m must declare a fixed kevent events[] array")
        cap = int(match.group(1))
        self.assertGreaterEqual(cap, 5)
        self.assertIn("jetsam_check_pending = true;", pfw_text)
        self.assertIn("PFWATCH_JETSAM_REQUEST_DIR", pfw_text)
        self.assertIn("pfwatch_jetsam_log_adapter", pfw_text)


class PfwatchRebootWatchTests(unittest.TestCase):
    work_tmp: tempfile.TemporaryDirectory[str]
    work: Path
    req_dir: Path
    req_path: Path
    pin_path: Path
    bin_path: Path
    log_path: Path
    lock_path: Path
    evidence_path: Path
    harness_uid: Path
    harness_strict: Path
    mock_ok: Path
    mock_fail: Path
    mock_sig: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.work_tmp = tempfile.TemporaryDirectory(prefix="pfwatch-reboot-test-")
        cls.work = Path(cls.work_tmp.name)
        cls.req_dir = cls.work / "reqdir"
        cls.req_dir.mkdir(mode=0o755)
        cls.req_path = cls.req_dir / ".liter8-reboot-request"
        cls.pin_path = cls.work / "l8reboot.sha256"
        cls.bin_path = cls.work / "l8reboot"
        cls.log_path = cls.work / "pfwatch.log"
        cls.lock_path = cls.work / "pfwatch.lock"
        cls.evidence_path = cls.work / "evidence.txt"

        harness_src = cls.work / "harness.c"
        harness_src.write_text(HARNESS_C)
        mock_src = cls.work / "mock_l8reboot.c"
        mock_src.write_text(MOCK_L8REBOOT_C)

        common_paths = [
            f"-DPFWATCH_REQUEST_PATH={c_string_literal(str(cls.req_path))}",
            f"-DPFWATCH_PIN_PATH={c_string_literal(str(cls.pin_path))}",
            f"-DPFWATCH_REBOOT_BIN={c_string_literal(str(cls.bin_path))}",
            f"-DPFWATCH_LOG_PATH={c_string_literal(str(cls.log_path))}",
        ]
        uid = os.getuid()

        cls.harness_uid = cls.work / "harness_uid"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-I",
                str(PHOTOFORCE_DIR),
                *common_paths,
                f"-DPFWATCH_ALLOWED_UID={uid}",
                f"-DPFWATCH_ROOT_UID={uid}",
                "-DPFWATCH_REQUIRE_ROOT_BIN=1",
                str(harness_src),
                "-o",
                str(cls.harness_uid),
            ],
            check=True,
        )

        cls.harness_strict = cls.work / "harness_strict"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-I",
                str(PHOTOFORCE_DIR),
                *common_paths,
                "-DPFWATCH_ALLOWED_UID=99999",
                "-DPFWATCH_ROOT_UID=0",
                "-DPFWATCH_REQUIRE_ROOT_BIN=1",
                str(harness_src),
                "-o",
                str(cls.harness_strict),
            ],
            check=True,
        )

        mock_common = [
            "xcrun",
            "clang",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            f"-DMOCK_REQ_PATH={c_string_literal(str(cls.req_path))}",
            f"-DMOCK_EVIDENCE_PATH={c_string_literal(str(cls.evidence_path))}",
        ]
        cls.mock_ok = cls.work / "mock_ok"
        subprocess.run(
            [*mock_common, "-DMOCK_EXIT_CODE=0", str(mock_src), "-o", str(cls.mock_ok)],
            check=True,
        )
        cls.mock_fail = cls.work / "mock_fail"
        subprocess.run(
            [*mock_common, "-DMOCK_EXIT_CODE=7", str(mock_src), "-o", str(cls.mock_fail)],
            check=True,
        )
        cls.mock_sig = cls.work / "mock_sig"
        subprocess.run(
            [
                *mock_common,
                "-DMOCK_EXIT_CODE=0",
                "-DMOCK_SIGNAL=SIGKILL",
                str(mock_src),
                "-o",
                str(cls.mock_sig),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.req_dir.exists():
            cls.req_dir.chmod(0o755)
        cls.work_tmp.cleanup()

    def setUp(self) -> None:
        self.req_dir.chmod(0o755)
        for p in list(self.req_dir.iterdir()):
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            else:
                p.unlink()
        for p in (
            self.pin_path,
            self.bin_path,
            self.log_path,
            self.lock_path,
            self.evidence_path,
        ):
            if p.is_symlink() or p.exists():
                if p.is_dir() and not p.is_symlink():
                    shutil.rmtree(p)
                else:
                    p.unlink()
        for extra in list(self.work.glob("extra_*")):
            if extra.is_dir() and not extra.is_symlink():
                shutil.rmtree(extra)
            else:
                extra.unlink()

    def install_valid_pin_and_bin(
        self, src_bin: Path | None = None, *, newline: bool = True
    ) -> str:
        chosen = src_bin or self.mock_ok
        shutil.copyfile(chosen, self.bin_path)
        self.bin_path.chmod(0o755)
        digest = hashlib.sha256(self.bin_path.read_bytes()).hexdigest()
        self.pin_path.write_text(digest + ("\n" if newline else ""))
        self.pin_path.chmod(0o600)
        return digest

    def create_request(self, mode: int = 0o600) -> None:
        self.req_path.write_text("1\n")
        self.req_path.chmod(mode)

    def run_harness(self, binary: Path, *args: str) -> subprocess.CompletedProcess[str]:
        res = subprocess.run([str(binary), *args], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"harness failed: {res.stdout}\n{res.stderr}")
        return res

    def parse_status(self, stdout: str) -> list[int]:
        statuses = []
        for line in stdout.splitlines():
            if line.startswith("STATUS="):
                statuses.append(int(line.split("=", 1)[1]))
        return statuses

    def parse_evidence(self) -> dict[str, str]:
        self.assertTrue(self.evidence_path.exists(), "mock l8reboot did not execute")
        result: dict[str, str] = {}
        for line in self.evidence_path.read_text().splitlines():
            k, v = line.split("=", 1)
            result[k] = v
        return result

    def test_01_absent_request_is_noop_with_zero_logs(self) -> None:
        self.install_valid_pin_and_bin()
        res = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res.stdout), [0])
        self.assertFalse(self.log_path.exists(), "absent request must write zero logs")
        self.assertFalse(self.evidence_path.exists(), "absent request must not execute binary")

    def test_02_valid_request_unlinks_before_exec_and_cleans_fds(self) -> None:
        for mode, newline in ((0o600, True), (0o644, False)):
            with self.subTest(mode=oct(mode), newline=newline):
                self.setUp()
                self.install_valid_pin_and_bin(newline=newline)
                self.create_request(mode=mode)

                res = self.run_harness(
                    self.harness_uid, "check-with-lock", str(self.lock_path)
                )
                self.assertEqual(self.parse_status(res.stdout), [1])
                self.assertFalse(self.req_path.exists(), "request must be unlinked")

                ev = self.parse_evidence()
                self.assertEqual(ev["argc"], "1")
                self.assertEqual(ev["argv0"], "l8reboot")
                self.assertEqual(
                    ev["req_exists"], "0", "request must be unlinked BEFORE binary executes"
                )
                self.assertEqual(ev["leaked_fds"], "0", "child must inherit no extra fds")
                self.assertEqual(ev["stdio"], "111")
                self.assertEqual(ev["env_count"], "1")
                self.assertEqual(
                    ev["env0"], "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                )

                log_text = self.log_path.read_text()
                self.assertIn("exited 0", log_text)
                self.assertIn("mock l8reboot stdout exit=0", log_text)

    def test_03_symlink_request_rejected_and_unlinked(self) -> None:
        self.install_valid_pin_and_bin()
        target = self.work / "extra_symlink_target"
        target.write_text("keep")
        target.chmod(0o600)

        for link_target in (target, self.work / "extra_dangling"):
            with self.subTest(dangling=(link_target != target)):
                self.setUp()
                self.install_valid_pin_and_bin()
                target.write_text("keep")
                target.chmod(0o600)
                self.req_path.symlink_to(link_target)

                res = self.run_harness(self.harness_uid, "check")
                self.assertEqual(self.parse_status(res.stdout), [-1])
                self.assertFalse(self.req_path.is_symlink(), "symlink request must be unlinked")
                self.assertFalse(self.evidence_path.exists())
                self.assertEqual(target.read_text(), "keep")
                self.assertIn("reboot rejected", self.log_path.read_text())

    def test_04_group_or_world_writable_request_rejected_and_unlinked(self) -> None:
        for bad_mode in (0o660, 0o620, 0o646, 0o666):
            with self.subTest(mode=oct(bad_mode)):
                self.setUp()
                self.install_valid_pin_and_bin()
                self.create_request(mode=bad_mode)

                res = self.run_harness(self.harness_uid, "check")
                self.assertEqual(self.parse_status(res.stdout), [-1])
                self.assertFalse(self.req_path.exists())
                self.assertFalse(self.evidence_path.exists())
                self.assertIn("group or world writable", self.log_path.read_text())

    def test_05_hardlink_fifo_and_directory_request_rejected(self) -> None:
        # Hardlinked request (st_nlink == 2)
        self.install_valid_pin_and_bin()
        other = self.work / "extra_hardlink"
        self.create_request(mode=0o600)
        os.link(self.req_path, other)
        res = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res.stdout), [-1])
        self.assertFalse(self.req_path.exists())
        self.assertTrue(other.exists())
        self.assertFalse(self.evidence_path.exists())
        self.assertIn("link count", self.log_path.read_text())

        # FIFO request (must not hang due to O_NONBLOCK)
        self.setUp()
        self.install_valid_pin_and_bin()
        os.mkfifo(self.req_path, 0o600)
        res_fifo = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_fifo.stdout), [-1])
        self.assertFalse(self.req_path.exists())
        self.assertFalse(self.evidence_path.exists())
        self.assertIn("not a regular file", self.log_path.read_text())

        # Directory request (must NOT be unlinked, and consecutive logs rate-limited)
        self.setUp()
        self.install_valid_pin_and_bin()
        self.req_path.mkdir(mode=0o755)
        res_dir = self.run_harness(self.harness_uid, "check-repeated", "3")
        self.assertEqual(self.parse_status(res_dir.stdout), [-1, -1, -1])
        self.assertTrue(self.req_path.is_dir(), "directory request must not be unlinked")
        self.assertFalse(self.evidence_path.exists())
        log_lines = self.log_path.read_text().splitlines()
        self.assertEqual(len(log_lines), 1, f"expected rate-limited single log line: {log_lines}")
        self.assertIn("directory", log_lines[0])

    def test_06_wrong_request_owner_and_unlink_failure_fail_closed(self) -> None:
        # Wrong owner via strict binary
        if os.getuid() in (0, 99999):
            self.skipTest("ownership mismatch test requires uid outside {0, 99999}")

        self.install_valid_pin_and_bin()
        self.create_request(mode=0o600)
        res = self.run_harness(self.harness_strict, "check")
        self.assertEqual(self.parse_status(res.stdout), [-1])
        self.assertFalse(self.req_path.exists(), "strict binary unlinks invalid-owner request")
        self.assertFalse(self.evidence_path.exists())

        # Unlink failure (0555 parent dir) must abort BEFORE binary execution and rate-limit logs
        self.setUp()
        self.install_valid_pin_and_bin()
        self.create_request(mode=0o600)
        self.req_dir.chmod(0o555)
        try:
            res_unlink_fail = self.run_harness(self.harness_uid, "check-repeated", "3")
        finally:
            self.req_dir.chmod(0o755)
        self.assertEqual(self.parse_status(res_unlink_fail.stdout), [-1, -1, -1])
        self.assertTrue(self.req_path.exists())
        self.assertFalse(
            self.evidence_path.exists(),
            "must NOT run l8reboot if unlink(request) failed",
        )
        log_lines = self.log_path.read_text().splitlines()
        self.assertEqual(len(log_lines), 1, f"expected rate-limited unlink failure: {log_lines}")
        self.assertIn("failed to unlink request", log_lines[0])

    def test_07_pin_missing_malformed_or_wrong_mode_rejected_one_shot(self) -> None:
        shutil.copyfile(self.mock_ok, self.bin_path)
        self.bin_path.chmod(0o755)
        valid_hex = hashlib.sha256(self.bin_path.read_bytes()).hexdigest()

        bad_pins: list[tuple[str, bytes | None, int]] = [
            ("missing", None, 0o600),
            ("uppercase", (valid_hex.upper() + "\n").encode(), 0o600),
            ("short", (valid_hex[:63] + "\n").encode(), 0o600),
            ("long", (valid_hex + "0\n").encode(), 0o600),
            ("bad_char", ("g" + valid_hex[1:] + "\n").encode(), 0o600),
            ("crlf", (valid_hex + "\r\n").encode(), 0o600),
            ("mode_0644", (valid_hex + "\n").encode(), 0o644),
            ("mode_0660", (valid_hex + "\n").encode(), 0o660),
        ]
        for label, content, mode in bad_pins:
            with self.subTest(case=label):
                self.setUp()
                shutil.copyfile(self.mock_ok, self.bin_path)
                self.bin_path.chmod(0o755)
                if content is not None:
                    self.pin_path.write_bytes(content)
                    self.pin_path.chmod(mode)
                self.create_request(mode=0o600)

                res = self.run_harness(self.harness_uid, "check")
                self.assertEqual(self.parse_status(res.stdout), [-1])
                self.assertFalse(self.req_path.exists(), "request must still be one-shot unlinked")
                self.assertFalse(self.evidence_path.exists())
                self.assertIn("pin", self.log_path.read_text())

        # Symlink pin
        self.setUp()
        shutil.copyfile(self.mock_ok, self.bin_path)
        self.bin_path.chmod(0o755)
        real_pin = self.work / "extra_real_pin"
        real_pin.write_text(valid_hex + "\n")
        real_pin.chmod(0o600)
        self.pin_path.symlink_to(real_pin)
        self.create_request(mode=0o600)
        res_sym = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_sym.stdout), [-1])
        self.assertFalse(self.req_path.exists())
        self.assertFalse(self.evidence_path.exists())

    def test_08_binary_sha256_mismatch_rejected(self) -> None:
        self.install_valid_pin_and_bin()
        wrong_digest = "0" * 64
        self.pin_path.write_text(wrong_digest + "\n")
        self.pin_path.chmod(0o600)
        self.create_request(mode=0o600)

        res = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res.stdout), [-1])
        self.assertFalse(self.req_path.exists())
        self.assertFalse(self.evidence_path.exists())
        self.assertIn("sha256 mismatch", self.log_path.read_text())

    def test_09_non_root_binary_pin_and_log_rejected_by_strict_binary(self) -> None:
        if os.getuid() in (0, 99999):
            self.skipTest("non-root owner check requires uid outside {0, 99999}")

        self.install_valid_pin_and_bin()
        res = self.run_harness(self.harness_strict, "strict-checks")
        self.assertEqual(res.stdout.strip(), "PIN_OK=0 BIN_OK=0 LOG_FD=-1")
        self.assertFalse(self.evidence_path.exists())

    def test_10_binary_bad_mode_symlink_hardlink_and_empty_rejected(self) -> None:
        for bad_mode in (0o775, 0o644, 0o777, 0o4755):
            with self.subTest(mode=oct(bad_mode)):
                self.setUp()
                self.install_valid_pin_and_bin()
                self.bin_path.chmod(bad_mode)
                self.create_request(mode=0o600)

                res = self.run_harness(self.harness_uid, "check")
                self.assertEqual(self.parse_status(res.stdout), [-1])
                self.assertFalse(self.req_path.exists())
                self.assertFalse(self.evidence_path.exists())
                self.assertIn("binary mode", self.log_path.read_text())

        # Symlink binary
        self.setUp()
        real_bin = self.work / "extra_real_bin"
        shutil.copyfile(self.mock_ok, real_bin)
        real_bin.chmod(0o755)
        digest = hashlib.sha256(real_bin.read_bytes()).hexdigest()
        self.pin_path.write_text(digest + "\n")
        self.pin_path.chmod(0o600)
        self.bin_path.symlink_to(real_bin)
        self.create_request(mode=0o600)
        res_sym = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_sym.stdout), [-1])
        self.assertFalse(self.req_path.exists())
        self.assertFalse(self.evidence_path.exists())

        # Hardlinked binary
        self.setUp()
        self.install_valid_pin_and_bin()
        os.link(self.bin_path, self.work / "extra_bin_link")
        self.create_request(mode=0o600)
        res_hl = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_hl.stdout), [-1])
        self.assertFalse(self.req_path.exists())
        self.assertFalse(self.evidence_path.exists())

        # Empty 0-byte binary
        self.setUp()
        self.bin_path.write_bytes(b"")
        self.bin_path.chmod(0o755)
        empty_digest = hashlib.sha256(b"").hexdigest()
        self.pin_path.write_text(empty_digest + "\n")
        self.pin_path.chmod(0o600)
        self.create_request(mode=0o600)
        res_empty = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_empty.stdout), [-1])
        self.assertFalse(self.req_path.exists())

    def test_11_child_nonzero_exit_and_signal_reaped_cleanly(self) -> None:
        # Non-zero exit code 7
        self.install_valid_pin_and_bin(self.mock_fail)
        self.create_request(mode=0o600)
        res = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res.stdout), [-2])
        self.assertFalse(self.req_path.exists())
        self.assertEqual(self.parse_evidence()["argc"], "1")
        self.assertIn("exited 7", self.log_path.read_text())

        # Signal termination (SIGKILL)
        self.setUp()
        self.install_valid_pin_and_bin(self.mock_sig)
        self.create_request(mode=0o600)
        res_sig = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_sig.stdout), [-2])
        self.assertIn("killed by signal", self.log_path.read_text())

        # Valid sha256 non-executable payload -> execve fails -> child _exit(127)
        self.setUp()
        self.bin_path.write_bytes(b"not-a-macho-or-script\n")
        self.bin_path.chmod(0o755)
        self.pin_path.write_text(
            hashlib.sha256(self.bin_path.read_bytes()).hexdigest() + "\n"
        )
        self.pin_path.chmod(0o600)
        self.create_request(mode=0o600)
        res_127 = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_127.stdout), [-2])
        self.assertIn("exited 127", self.log_path.read_text())

    def test_12_monotonic_two_second_polling_gate(self) -> None:
        self.install_valid_pin_and_bin()
        res = self.run_harness(self.harness_uid, "poll-gate")
        self.assertIn("POLL_GATE=0", res.stdout)
        ev = self.parse_evidence()
        self.assertEqual(ev["argv0"], "l8reboot")
        self.assertEqual(ev["req_exists"], "0")

    def test_13_pfwatch_log_symlink_fifo_and_hardlink_refusal(self) -> None:
        # Symlink target must remain unmodified even across direct log and full execution
        sentinel = self.work / "extra_log_sentinel"
        sentinel.write_text("ORIGINAL\n")
        self.log_path.symlink_to(sentinel)

        res = self.run_harness(self.harness_uid, "safe-log")
        self.assertEqual(res.stdout.strip(), "LOG_FD=-1")
        self.assertEqual(sentinel.read_text(), "ORIGINAL\n")

        self.install_valid_pin_and_bin()
        self.create_request(mode=0o600)
        res_exec = self.run_harness(self.harness_uid, "check")
        self.assertEqual(self.parse_status(res_exec.stdout), [1])
        self.assertEqual(self.parse_evidence()["argv0"], "l8reboot")
        self.assertEqual(sentinel.read_text(), "ORIGINAL\n")

        # FIFO log refusal
        self.setUp()
        os.mkfifo(self.log_path, 0o644)
        res_fifo = self.run_harness(self.harness_uid, "safe-log")
        self.assertEqual(res_fifo.stdout.strip(), "LOG_FD=-1")

        # Hardlink log refusal
        self.setUp()
        other_log = self.work / "extra_other_log"
        other_log.write_text("ORIGINAL\n")
        os.link(other_log, self.log_path)
        res_hl = self.run_harness(self.harness_uid, "safe-log")
        self.assertEqual(res_hl.stdout.strip(), "LOG_FD=-1")
        self.assertEqual(other_log.read_text(), "ORIGINAL\n")

    def test_13b_posterboard_log_independent_of_strict_reboot_log(self) -> None:
        """Regression: adding the reboot duty must not change PosterBoard logging.
        main's opener (rotation + O_NOFOLLOW) appends regardless of owner/link
        count; only reboot log lines use the strict root/nlink==1 open."""
        strict = self.harness_strict

        # Hard-linked log: PosterBoard path appends, strict reboot path refuses.
        self.setUp()
        other_log = self.work / "extra_pb_other_log"
        other_log.write_text("ORIGINAL\n")
        os.link(other_log, self.log_path)
        self.assertEqual(self.run_harness(strict, "safe-log").stdout.strip(), "LOG_FD=-1")
        res_pb = self.run_harness(strict, "posterboard-log")
        self.assertNotEqual(res_pb.stdout.strip(), "LOG_FD=-1")
        self.assertEqual(other_log.read_text(), "ORIGINAL\n[pfwatch] posterboard-log-line\n")

        # Never write through a symlink, on either path.
        self.setUp()
        sentinel = self.work / "pb_sentinel"
        sentinel.write_text("ORIGINAL\n")
        self.log_path.symlink_to(sentinel)
        self.assertEqual(self.run_harness(strict, "posterboard-log").stdout.strip(), "LOG_FD=-1")
        self.assertEqual(self.run_harness(strict, "safe-log").stdout.strip(), "LOG_FD=-1")
        self.assertEqual(sentinel.read_text(), "ORIGINAL\n")

        # The reboot path's own log lines still honour the strict open (nlink==1):
        # with harness_uid (so pin/bin ownership matches the test user), check
        # executes l8reboot while refusing to append to the hard-linked log.
        self.setUp()
        other_log = self.work / "extra_pb_other_log2"
        other_log.write_text("ORIGINAL\n")
        os.link(other_log, self.log_path)
        self.install_valid_pin_and_bin()
        self.create_request(mode=0o600)
        self.assertEqual(self.parse_status(self.run_harness(self.harness_uid, "check").stdout), [1])
        self.assertEqual(self.parse_evidence()["argv0"], "l8reboot")
        self.assertEqual(other_log.read_text(), "ORIGINAL\n")

    def test_14_source_invariants(self) -> None:
        hdr_text = REBOOT_HDR.read_text()
        pfw_text = PFWATCH_M.read_text()

        for label, src_text in (("pfwatch_reboot.h", hdr_text), ("pfwatch.m", pfw_text)):
            no_comments = re.sub(r"/\*.*?\*/", "", src_text, flags=re.DOTALL)
            no_comments = re.sub(r"//.*", "", no_comments)
            self.assertIsNone(
                re.search(r"\breboot\s*\(", no_comments),
                f"{label} must never call reboot()",
            )
            self.assertIsNone(
                re.search(r"\breboot3\s*\(", no_comments),
                f"{label} must never call reboot3()",
            )
            self.assertIsNone(
                re.search(r"\bkill\s*\(\s*1\s*,", no_comments),
                f"{label} must never call kill(1, ...)",
            )
            self.assertNotIn("SIGTERM", no_comments)
            self.assertNotIn("SIGKILL", no_comments)

        self.assertNotIn("Foundation", hdr_text)
        self.assertNotIn("ptrauth.h", hdr_text)
        self.assertNotIn("@interface", hdr_text)
        self.assertNotIn("@implementation", hdr_text)

        # Preserve PosterBoard adaptive backoff and rotation logging in pfwatch.m.
        self.assertIn("failure_backoff_ms(", pfw_text)
        self.assertIn("kWatchLogBackup", pfw_text)
        self.assertIn("O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW", pfw_text)
        self.assertIn("EVFILT_VNODE", pfw_text)
        self.assertIn("EVFILT_PROC", pfw_text)
        self.assertIn("NOTE_EXIT", pfw_text)
        self.assertIn("kevent(", pfw_text)
        self.assertIn("(void)pfwatch_reboot_poll_if_due(&reboot_state);", pfw_text)
        self.assertIn("discovery_backoff_ms(", pfw_text)
        self.assertNotIn("idle_ticks", pfw_text)
        undef_pos = pfw_text.index("#undef main")
        inc_pos = pfw_text.index('#include "pfwatch_reboot.h"')
        self.assertLess(undef_pos, inc_pos)

        self.assertNotIn("fopen(", pfw_text)
        # PosterBoard logging is pfwatch.m's own open_watch_log_fd(); the strict
        # root/nlink==1 helper belongs to the reboot log lines only.
        self.assertNotIn("pfwatch_open_safe_log_fd(", pfw_text)
        self.assertIn("static int open_watch_log_fd(void)", pfw_text)
        self.assertEqual(pfw_text.count("pfwatch_reboot_poll_if_due("), 1)
        self.assertIn(
            "O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC",
            hdr_text,
        )

    def test_15_ios_sdk_build_sh_and_entitlements(self) -> None:
        sdk = resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable (set LITER8_IOS_SDK or install Xcode)")

        self.assertTrue(os.access(BUILD_SH, os.X_OK), "build.sh must be executable")
        syntax = subprocess.run(["sh", "-n", str(BUILD_SH)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        expected_ents = plistlib.loads(PFWATCH_ENT.read_bytes())
        self.assertEqual(
            expected_ents,
            {
                "com.apple.system-task-ports": True,
                "com.apple.system-task-ports.control": True,
                "platform-application": True,
                "task_for_pid-allow": True,
            },
        )

        with tempfile.TemporaryDirectory(prefix="pfwatch-sdk-") as tmp:
            stage = Path(tmp)
            stage_pf = stage / "device/photoforce"
            stage_tools = stage / "tools"
            stage_pf.mkdir(parents=True)
            stage_tools.mkdir(parents=True)

            for item in PHOTOFORCE_DIR.iterdir():
                if item.name in ("pfwatch", "pfruntimeprobe"):
                    continue
                shutil.copy2(item, stage_pf / item.name)
            # pfwatch_jetsam.h includes ../common/l8_jbroot.h and
            # ../launchdhook/lhook_jetsam.h by relative path.
            for rel_hdr in ("device/common/l8_jbroot.h", "device/launchdhook/lhook_jetsam.h"):
                dst = stage / rel_hdr
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel_hdr, dst)
            if TOOLS_LDID.exists():
                shutil.copy2(TOOLS_LDID, stage_tools / TOOLS_LDID.name)

            build_res = subprocess.run(
                [str(stage_pf / "build.sh")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                build_res.returncode,
                0,
                f"build.sh failed:\nSTDOUT:\n{build_res.stdout}\nSTDERR:\n{build_res.stderr}",
            )

            # Confirm pfwatch.m + pfwatch_reboot.h also compile cleanly under -Wextra -Werror.
            strict_obj = stage / "pfwatch_strict.o"
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-isysroot",
                    sdk,
                    "-arch",
                    "arm64",
                    "-miphoneos-version-min=15.0",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(stage_pf / "pfwatch.m"),
                    "-o",
                    str(strict_obj),
                ],
                check=True,
            )

            ldid = resolve_ldid()
            for name in ("pfruntimeprobe", "pfwatch"):
                built = stage_pf / name
                self.assertTrue(built.is_file(), f"missing {name}")
                archs = subprocess.check_output(["lipo", "-archs", str(built)], text=True).split()
                self.assertEqual(sorted(archs), ["arm64", "arm64e"])

                cs_dv = subprocess.run(
                    ["codesign", "-dv", str(built)], capture_output=True, text=True
                )
                cs_text = cs_dv.stdout + cs_dv.stderr
                self.assertEqual(cs_dv.returncode, 0, cs_text)
                self.assertIn("flags=0x2(adhoc)", cs_text)

                cs_v = subprocess.run(
                    ["codesign", "-v", str(built)], capture_output=True, text=True
                )
                self.assertEqual(cs_v.returncode, 0, cs_v.stdout + cs_v.stderr)

                for arch in ("arm64", "arm64e"):
                    slice_path = stage / f"{name}.{arch}"
                    subprocess.run(
                        ["lipo", "-thin", arch, str(built), "-output", str(slice_path)],
                        check=True,
                    )
                    ent_raw = subprocess.check_output([ldid, "-e", str(slice_path)], text=True)
                    ents = plistlib.loads(ent_raw.encode("utf-8"))
                    self.assertEqual(ents, expected_ents)
                    self.assertNotIn("com.apple.private.xpc.launchd.userspace-reboot", ents)

                    imports = set(
                        subprocess.check_output(
                            ["nm", "-arch", arch, "-u", str(built)], text=True
                        ).splitlines()
                    )
                    self.assertNotIn("_reboot", imports)
                    self.assertNotIn("_reboot3", imports)


if __name__ == "__main__":
    unittest.main(verbosity=2)
