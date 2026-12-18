#!/usr/bin/env python3
"""Exercise the foreground helper with a fake power service and real signals."""
import select
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "device/idleassert/idleassert.c"
MOCK = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

int IOPMAssertionCreateWithName(const char *type, uint32_t level, const char *name, uint32_t *id) {
    if (strcmp(type, "PreventUserIdleSystemSleep") || level != 255 || !*name)
        abort();
    if (getenv("FAIL_CREATE")) return -1;
    *id = getenv("NULL_ID") ? 0 : 42;
    if (getenv("EARLY_STOP")) raise(SIGTERM);
    return 0;
}
int IOPMAssertionRelease(uint32_t id) {
    printf("release %u\n", (unsigned)id);
    return getenv("FAIL_RELEASE") ? -1 : 0;
}
"""


class IdleAssertion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.binary = root / "idleassert"
        (root / "CoreFoundation").mkdir()
        (root / "CoreFoundation/CoreFoundation.h").write_text(
            "typedef const char *CFStringRef;\n#define CFSTR(x) (x)\n")
        mock = root / "mock.c"
        mock.write_text(MOCK)
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", root,
                        SOURCE, mock, "-o", cls.binary], check=True)

    def test_acquisition_failure(self):
        for flag in ("FAIL_CREATE", "NULL_ID"):
            with self.subTest(flag=flag):
                result = subprocess.run([self.binary], env={flag: "1"}, timeout=5,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("Cannot defer", result.stderr)

    def test_stop_during_acquisition_and_release_failure(self):
        result = subprocess.run([self.binary], env={"EARLY_STOP": "1", "FAIL_RELEASE": "1"},
                                timeout=5, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Cannot release", result.stderr)
        self.assertEqual(result.stdout.splitlines()[1:], ["release 42"])

    def test_release_on_stop(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig), subprocess.Popen(
                [self.binary], env={}, stdout=subprocess.PIPE, text=True
            ) as child:
                try:
                    self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                    self.assertIn("assertion active", child.stdout.readline())
                    child.send_signal(sig)
                    self.assertEqual(child.wait(timeout=5), 0)
                    self.assertEqual(child.stdout.read(), "release 42\n")
                finally:
                    if child.poll() is None:
                        child.kill()


if __name__ == "__main__":
    unittest.main()
