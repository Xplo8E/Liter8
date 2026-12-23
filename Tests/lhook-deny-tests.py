#!/usr/bin/env python3
"""Check the shipped exclusions, missing-file fallback and upgrade merge."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "device/launchdhook"


class DenyPolicy(unittest.TestCase):
    def test_defaults(self):
        names = [s for line in (SRC / "lhook.deny").read_text().splitlines()
                 if (s := line.strip()) and not s.startswith("#")]
        source = (SRC / "lhook.c").read_text()
        fallback = source.split("kDefaultDeny[] = {", 1)[1].split("};", 1)[0]
        self.assertEqual(names.count("ShopeeTW"), 1)
        self.assertCountEqual(names, re.findall(r'"([^"]+)"', fallback))

    def test_upgrade(self):
        # Exercise only the policy merge in a temporary directory, without SSH.
        installer = (SRC / "install-sshrd.sh").read_text()
        merge = installer.split("f=/mnt2/jb/etc/lhook.deny\n", 1)[1].split("'", 1)[0]
        with tempfile.TemporaryDirectory() as work:
            policy = Path(work) / "lhook.deny"

            def update():
                subprocess.run(["sh", "-ec", "f=lhook.deny\n" + merge], cwd=work,
                               check=True, stdout=subprocess.DEVNULL)

            update()
            self.assertFalse(policy.exists())
            policy.write_text("GSSCred\nCustomApp")
            update()
            self.assertEqual(policy.read_text().splitlines(), ["GSSCred", "CustomApp", "ShopeeTW"])
            once = policy.read_bytes()
            update()
            self.assertEqual(policy.read_bytes(), once)


if __name__ == "__main__":
    unittest.main()
