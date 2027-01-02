#!/usr/bin/env python3
"""`survey` scopes board-specific components instead of picking by filename.

A three-device extraction tree holds `iBSS.d321…`, `iBSS.d331p…` and
`iBSS.d331pap…`. Choosing the alphabetically first one reported d321ap iBoot
rows as if they were the tree's, which is cross-device contamination in the
first command a port runs. These cover the selection rules against synthetic
IM4P containers: the payload bytes are arbitrary, and the assertions read which
image was surveyed, not whether a resolver succeeded.

The discriminator is `ibec-ignore-pinot-failure`, whose row is skipped with
"no pinot-panel-id in this ibec" unless the surveyed image carries the driver
string. Putting it in one board's iBEC makes the chosen image visible in the
table.
"""

import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(sys.argv[1] if len(sys.argv) > 1 else ".build/debug/liter8").resolve()
DRIVER = b"pinot-panel-id"
FILLER = b"\x00" * 512


def der(tag, body):
    size = len(body)
    if size < 128:
        header = bytes([tag, size])
    elif size < 256:
        header = bytes([tag, 0x81, size])
    else:
        header = bytes([tag, 0x82, size >> 8, size & 0xFF])
    return header + body


def im4p(fourcc, description, payload):
    """A minimal uncompressed IM4P: type, fourcc, description, payload."""
    return der(0x30, b"".join([
        der(0x16, b"IM4P"),
        der(0x16, fourcc.encode()),
        der(0x16, description.encode()),
        der(0x04, payload),
    ]))


def write_component(directory, filename, fourcc, payload):
    path = Path(directory) / "Firmware" / "all_flash" / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(im4p(fourcc, "component", payload))
    return path


def two_board_tree(root):
    """d321 without the Pinot driver, d331p with it, one shared kernelcache."""
    write_component(root, "iBSS.d321.RELEASE.im4p", "ibss", FILLER)
    write_component(root, "iBEC.d321.RELEASE.im4p", "ibec", FILLER)
    write_component(root, "iBSS.d331p.RELEASE.im4p", "ibss", FILLER)
    write_component(root, "iBEC.d331p.RELEASE.im4p", "ibec", FILLER + DRIVER + FILLER)
    write_component(root, "kernelcache.release.iphone11", "krnl", FILLER)


def write_manifest(root, identities):
    """A BuildManifest whose identities say which component files each board uses.

    `identities` maps device class to (iBSS filename, iBEC filename), which is
    how the real 22H390 manifest maps `d331pap` onto `iBSS.d331p.RELEASE.im4p`.
    """
    document = {
        "ProductVersion": "18.7.12",
        "ProductBuildVersion": "22H390",
        "BuildIdentities": [
            {
                "Info": {"DeviceClass": device_class, "RestoreBehavior": "Erase"},
                "Manifest": {
                    "iBSS": {"Info": {"Path": f"Firmware/dfu/{ibss}"}},
                    "iBEC": {"Info": {"Path": f"Firmware/dfu/{ibec}"}},
                },
            }
            for device_class, (ibss, ibec) in identities.items()
        ],
    }
    (Path(root) / "BuildManifest.plist").write_bytes(plistlib.dumps(document))


def three_device_tree(root):
    """The 22H390 shape: the component suffix is not the device class."""
    write_component(root, "iBSS.d321.RELEASE.im4p", "ibss", FILLER)
    write_component(root, "iBEC.d321.RELEASE.im4p", "ibec", FILLER)
    write_component(root, "iBSS.d331.RELEASE.im4p", "ibss", FILLER)
    write_component(root, "iBEC.d331.RELEASE.im4p", "ibec", FILLER)
    write_component(root, "iBSS.d331p.RELEASE.im4p", "ibss", FILLER)
    write_component(root, "iBEC.d331p.RELEASE.im4p", "ibec", FILLER + DRIVER + FILLER)
    write_manifest(root, {
        "d321ap": ("iBSS.d321.RELEASE.im4p", "iBEC.d321.RELEASE.im4p"),
        "d331ap": ("iBSS.d331.RELEASE.im4p", "iBEC.d331.RELEASE.im4p"),
        "d331pap": ("iBSS.d331p.RELEASE.im4p", "iBEC.d331p.RELEASE.im4p"),
    })


def survey(*arguments):
    completed = subprocess.run(
        [str(CLI), "survey", *map(str, arguments)],
        capture_output=True,
        text=True,
    )
    return completed


class BoardScopedSelection(unittest.TestCase):
    def test_single_board_tree_is_surveyed_without_a_board_argument(self):
        with tempfile.TemporaryDirectory() as scratch:
            write_component(scratch, "iBSS.d331p.RELEASE.im4p", "ibss", FILLER)
            write_component(scratch, "iBEC.d331p.RELEASE.im4p", "ibec", FILLER + DRIVER)
            completed = survey(scratch)

        self.assertNotIn("ambiguous", completed.stdout)
        self.assertNotIn("needs --board", completed.stdout)
        self.assertIn("[d331p]", completed.stdout)
        # The one ibec that exists is the one surveyed, so the driver is found.
        self.assertNotIn("no pinot-panel-id", completed.stdout)

    def test_tree_without_board_tokens_still_surveys(self):
        """Extraction trees whose components carry no device class still work."""
        with tempfile.TemporaryDirectory() as scratch:
            write_component(scratch, "iBSS.im4p", "ibss", FILLER)
            write_component(scratch, "iBEC.im4p", "ibec", FILLER)
            completed = survey(scratch)

        self.assertNotIn("ambiguous", completed.stdout)
        self.assertNotIn("needs --board", completed.stdout)

    def test_two_boards_without_a_board_argument_report_ambiguity(self):
        with tempfile.TemporaryDirectory() as scratch:
            two_board_tree(scratch)
            completed = survey(scratch)

        self.assertIn("ambiguous (d321, d331p); needs --board", completed.stdout)
        # Both containers, not just the one whose name sorts first.
        self.assertIn("iBSS.d321.RELEASE.im4p", completed.stdout)
        self.assertIn("iBSS.d331p.RELEASE.im4p", completed.stdout)
        # The shared kernelcache is not board-scoped, so its plans still run.
        self.assertNotIn("kernel    restore                   skipped, ambiguous",
                         completed.stdout)

    def test_board_argument_selects_that_boards_image(self):
        with tempfile.TemporaryDirectory() as scratch:
            two_board_tree(scratch)
            completed = survey(scratch, "--board", "d331p")

        self.assertNotIn("ambiguous", completed.stdout)
        self.assertNotIn("no pinot-panel-id", completed.stdout)

    def test_board_argument_selects_the_other_board_too(self):
        """The same tree with the other board surveys the image without the driver."""
        with tempfile.TemporaryDirectory() as scratch:
            two_board_tree(scratch)
            completed = survey(scratch, "--board", "d321")

        self.assertNotIn("ambiguous", completed.stdout)
        self.assertIn("skipped, no pinot-panel-id in this ibec", completed.stdout)

    def test_board_argument_with_no_match_fails_explicitly(self):
        with tempfile.TemporaryDirectory() as scratch:
            write_component(scratch, "iBSS.d321.RELEASE.im4p", "ibss", FILLER)
            write_component(scratch, "iBEC.d321.RELEASE.im4p", "ibec", FILLER)
            completed = survey(scratch, "--board", "d331pap")

        self.assertNotEqual(completed.returncode, 0)
        self.assertRegex(completed.stderr, r"no ibe[cs] for board d331pap")
        self.assertIn("d321", completed.stderr)


class ManifestScopedSelection(unittest.TestCase):
    """Board names come from BuildManifest, not from the filename suffix.

    In 22H390 the iPhone11,6 (`d331pap`) identity uses `iBSS.d331p`, so matching
    `--board d331pap` against the filename can never work.
    """

    def test_ambiguity_names_device_classes_not_file_suffixes(self):
        with tempfile.TemporaryDirectory() as scratch:
            three_device_tree(scratch)
            completed = survey(scratch)

        self.assertIn(
            "ambiguous (d321ap, d331ap, d331pap); needs --board", completed.stdout
        )
        self.assertIn("[d331pap]", completed.stdout)

    def test_board_argument_resolves_a_manifest_mapped_component(self):
        """`--board d331pap` surveys d331p's iBEC, the one with the driver."""
        with tempfile.TemporaryDirectory() as scratch:
            three_device_tree(scratch)
            completed = survey(scratch, "--board", "d331pap")

        self.assertNotIn("ambiguous", completed.stdout)
        self.assertNotIn("no pinot-panel-id", completed.stdout)

    def test_manifest_mapping_still_distinguishes_the_other_boards(self):
        with tempfile.TemporaryDirectory() as scratch:
            three_device_tree(scratch)
            completed = survey(scratch, "--board", "d331ap")

        self.assertNotIn("ambiguous", completed.stdout)
        self.assertIn("skipped, no pinot-panel-id in this ibec", completed.stdout)

    def test_unknown_board_is_listed_against_the_manifest_classes(self):
        with tempfile.TemporaryDirectory() as scratch:
            three_device_tree(scratch)
            completed = survey(scratch, "--board", "n104ap")

        self.assertNotEqual(completed.returncode, 0)
        self.assertRegex(completed.stderr, r"no ibe[cs] for board n104ap")
        self.assertIn("d331pap", completed.stderr)


if __name__ == "__main__":
    # The CLI under test is argv[1]; unittest must not read it as a test name.
    unittest.main(argv=[sys.argv[0]])
