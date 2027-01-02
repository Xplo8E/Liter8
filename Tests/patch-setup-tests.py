#!/usr/bin/env python3
"""Method type-encoding shapes `patch_setup.discover_targets` accepts.

The patcher walks every class-owned `controllerNeedsToRun` and requires its
method type encoding. Where that string lives is the compiler's choice, and it
differs between the two firmware shapes measured so far:

  __TEXT,__objc_methtype — every class in the iOS 27 Setup image.
  __TEXT,__cstring      — the Swift (`_TtC5Setup…`) classes of the iOS 18
                          image, whose relative types delta points into the C
                          string pool beside the mangled names.

These assemble a small Mach-O with real relative method lists so each shape is
checked against the patcher itself rather than against a fixture offset. They
also pin that a third shape still fails: a broader "resolves to any string"
rule would accept a wrong delta and patch the wrong instruction.
"""

import importlib.util
import io
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

# device/ is a script directory, not a package, so load the patcher the same
# way scripts/measure_guards.py does: from its file path.
_SPEC = importlib.util.spec_from_file_location(
    "patch_setup", Path(__file__).resolve().parent.parent / "device" / "patch_setup.py"
)
assert _SPEC is not None and _SPEC.loader is not None
patch_setup = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(patch_setup)
discover_targets = patch_setup.discover_targets
patch_main = patch_setup.main

BASE = 0x100000000
RET = 0xD65F03C0
MOV_W0_0 = 0x52800000
SELECTOR = b"controllerNeedsToRun"
ENCODING = b"B16@0:8"
WRONG_ENCODING = b"v16@0:8"
# class_t (0x28) + class_ro_t (0x28) + one selector-reference slot.
CLASS_STRIDE = 0x58

# File order. The relative deltas below assume __objc_data sits after
# __objc_methlist, so every selector slot is a positive delta.
SECTIONS = (
    ("__TEXT", "__text"),
    ("__TEXT", "__objc_methlist"),
    ("__TEXT", "__objc_methname"),
    ("__TEXT", "__objc_methtype"),
    ("__TEXT", "__cstring"),
    ("__DATA_CONST", "__objc_classlist"),
    ("__DATA_CONST", "__objc_data"),
)


def align(value, boundary=8):
    return (value + boundary - 1) // boundary * boundary


def build(classes, omit=()):
    """Assemble a thin arm64e Mach-O holding the given classes.

    `classes` is a list of dicts with `name` and `types`, where `types` names
    where that method's encoding points: `methtype`, `cstring`, `wrong` (a
    different encoding inside __cstring), `methname` (a real selector string in
    an unaccepted section), or `unmapped` (no section at all).

    `omit` names sections to leave out of the image, for testing which of them
    the patcher requires.
    """
    sections = tuple(s for s in SECTIONS if s[1] not in omit)
    names = [spec["name"] for spec in classes]
    sizes = {
        "__text": 8 * len(classes),
        "__objc_methlist": 24 * len(classes),
        "__objc_methname": align(len(SELECTOR) + 1 + sum(len(n) + 1 for n in names)),
        "__objc_methtype": 16,
        "__cstring": 24,
        "__objc_classlist": 8 * len(classes),
        "__objc_data": CLASS_STRIDE * len(classes),
    }
    segments = []
    for segment, _ in sections:
        if segment not in segments:
            segments.append(segment)
    counts = {s: sum(1 for seg, _ in sections if seg == s) for s in segments}

    offsets = {}
    cursor = align(32 + sum(72 + 80 * counts[s] for s in segments), 16)
    for _, name in sections:
        offsets[name] = cursor
        cursor = align(cursor + sizes[name])

    def va(name, extra=0):
        return BASE + offsets[name] + extra

    # Selector strings and class names share __objc_methname, as in the real
    # image: the patcher tries that section first for both.
    methname = bytearray(sizes["__objc_methname"])
    methname[0:len(SELECTOR) + 1] = SELECTOR + b"\x00"
    name_at = {}
    slot = len(SELECTOR) + 1
    for name in names:
        name_at[name] = slot
        methname[slot:slot + len(name) + 1] = name.encode() + b"\x00"
        slot += len(name) + 1

    text = struct.pack("<II", MOV_W0_0, RET) * len(classes)
    methlist = bytearray(sizes["__objc_methlist"])
    classlist = bytearray(sizes["__objc_classlist"])
    data = bytearray(sizes["__objc_data"])

    for index, spec in enumerate(classes):
        list_offset = 24 * index
        entry = offsets["__objc_methlist"] + list_offset + 8
        entry_va = BASE + entry
        selector_slot_va = BASE + offsets["__objc_data"] + CLASS_STRIDE * index + 0x50
        implementation_va = BASE + offsets["__text"] + 8 * index

        kind = spec["types"]
        # Resolved lazily: a `methtype` class in an image built with
        # omit=("__objc_methtype",) has no such section to point at.
        target = {
            "methtype": ("__objc_methtype", 0),
            "cstring": ("__cstring", 0),
            "wrong": ("__cstring", len(ENCODING) + 1),
            "methname": ("__objc_methname", 0),
            "unmapped": None,
        }[kind]
        types_va = BASE + 0x9000000 if target is None else va(*target)

        flags = spec.get("flags", 0x8000000C)
        struct.pack_into("<II", methlist, list_offset, flags, spec.get("count", 1))
        struct.pack_into(
            "<iii",
            methlist,
            list_offset + 8,
            selector_slot_va - entry_va,
            types_va - (entry_va + 4),
            implementation_va - (entry_va + 8),
        )

        class_va = BASE + offsets["__objc_data"] + CLASS_STRIDE * index
        row = CLASS_STRIDE * index
        struct.pack_into("<Q", data, row + 0x20, (class_va + 0x28) - BASE)
        struct.pack_into("<Q", data, row + 0x28 + 0x18, va("__objc_methname", name_at[spec["name"]]) - BASE)
        struct.pack_into("<Q", data, row + 0x28 + 0x20, BASE + offsets["__objc_methlist"] + list_offset - BASE)
        struct.pack_into("<Q", data, row + 0x50, va("__objc_methname") - BASE)
        struct.pack_into("<Q", classlist, 8 * index, class_va - BASE)

    blobs = {
        "__text": text,
        "__objc_methlist": bytes(methlist),
        "__objc_methname": bytes(methname),
        "__objc_methtype": ENCODING + b"\x00",
        "__cstring": ENCODING + b"\x00" + WRONG_ENCODING + b"\x00",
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
        image[command + 8:command + 8 + 16] = segment.encode().ljust(16, b"\x00")
        struct.pack_into(
            "<QQQQiiII",
            image,
            command + 24,
            BASE + start,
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
            image[section_offset:section_offset + 16] = name.encode().ljust(16, b"\x00")[:16]
            image[section_offset + 16:section_offset + 32] = segment.encode().ljust(16, b"\x00")
            struct.pack_into("<QQ", image, section_offset + 32, BASE + offsets[name], len(blob))
            struct.pack_into("<IIIIII", image, section_offset + 48, offsets[name], 3, 0, 0, 0, 0)
            section_offset += 80
        command += size
    for name, blob in blobs.items():
        if name in offsets:
            image[offsets[name]:offsets[name] + len(blob)] = blob
    return bytes(image)


class AcceptsMeasuredShapes(unittest.TestCase):
    def test_objc_methtype_shape_yields_every_class_target(self):
        """The iOS 27 shape: every encoding in __objc_methtype."""
        targets = discover_targets(build([
            {"name": "BuddyPaymentController", "types": "methtype"},
            {"name": "BuddyLocaleController", "types": "methtype"},
        ]))
        self.assertEqual(
            [t["class"] for t in targets],
            ["BuddyPaymentController", "BuddyLocaleController"],
        )
        self.assertEqual({t["types"] for t in targets}, {"B16@0:8"})
        # IMPs sort ascending and land inside the 8-byte __text stub each.
        self.assertEqual([t["offset"] for t in targets], sorted(t["offset"] for t in targets))

    def test_swift_cstring_shape_is_accepted(self):
        """The iOS 18 shape: a Swift class's encoding sits in __TEXT,__cstring."""
        targets = discover_targets(build([
            {"name": "_TtC5Setup19BuddyChildSetupFlow", "types": "cstring"},
            {"name": "_TtC5Setup27BuddyMultitaskingController", "types": "cstring"},
            {"name": "BuddyPaymentController", "types": "methtype"},
        ]))
        self.assertEqual(len(targets), 3)
        self.assertEqual({t["types"] for t in targets}, {"B16@0:8"})
        self.assertIn(
            "_TtC5Setup19BuddyChildSetupFlow", [t["class"] for t in targets]
        )

    def test_both_shapes_in_one_image_are_counted_once_each(self):
        """A build that mixes them still reports one target per class."""
        targets = discover_targets(build([
            {"name": "A", "types": "methtype"},
            {"name": "B", "types": "cstring"},
            {"name": "C", "types": "methtype"},
            {"name": "D", "types": "cstring"},
        ]))
        self.assertEqual([t["class"] for t in targets], ["A", "B", "C", "D"])


class RejectsThirdShapes(unittest.TestCase):
    def test_encoding_in_an_unaccepted_section_raises(self):
        """__objc_methname holds a real string, but it is not a type encoding.

        This is the case a "types resolves to something" rule would wave
        through.
        """
        with self.assertRaises(ValueError) as raised:
            discover_targets(build([{"name": "Odd", "types": "methname"}]))
        self.assertIn("unexpected types", str(raised.exception))
        self.assertIn("controllerNeedsToRun", str(raised.exception))

    def test_wrong_encoding_inside_an_accepted_section_raises(self):
        """Void-returning and BOOL-returning are different operations."""
        with self.assertRaises(ValueError) as raised:
            discover_targets(build([{"name": "Odd", "types": "wrong"}]))
        self.assertIn("'v16@0:8'", str(raised.exception))

    def test_unmapped_types_pointer_raises(self):
        with self.assertRaises(ValueError) as raised:
            discover_targets(build([{"name": "Odd", "types": "unmapped"}]))
        self.assertIn("unexpected types None", str(raised.exception))

    def test_image_without_objc_methtype_raises(self):
        """__cstring is a fallback, not a substitute for the measured shape.

        A build that drops __objc_methtype must be refused outright rather
        than discovered through a __cstring-only path nothing has measured.
        """
        with self.assertRaises(ValueError) as raised:
            discover_targets(
                build([{"name": "Odd", "types": "cstring"}], omit=("__objc_methtype",))
            )
        self.assertIn("__objc_methtype", str(raised.exception))

    def test_method_list_that_is_not_relative_raises(self):
        with self.assertRaises(ValueError) as raised:
            discover_targets(build([{"name": "Odd", "types": "methtype", "flags": 0x0C}]))
        self.assertIn("unsupported method_list_t", str(raised.exception))

    def test_truncated_binary_raises_value_error(self):
        for payload in (b"", b"\xcf\xfa\xed\xfe", b"short-binary-19byte"):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(ValueError, "truncated"):
                    discover_targets(payload)

    def test_non_macho_magic_raises_value_error(self):
        payload = b"\xca\xfe\xba\xbe" + b"\x00" * 28
        with self.assertRaisesRegex(ValueError, "expected 64-bit Mach-O magic 0xfeedfacf"):
            discover_targets(payload)


class CountGuard(unittest.TestCase):
    """`--expect-count` is the exact-build oracle; it must refuse a mismatch."""

    def run_patch(self, image, *arguments):
        with tempfile.TemporaryDirectory() as scratch:
            setup = Path(scratch) / "Setup"
            setup.write_bytes(image)
            return patch_main([str(setup), *arguments])

    def test_matching_count_is_accepted(self):
        image = build([{"name": n, "types": "cstring"} for n in ("A", "B")])
        self.assertEqual(self.run_patch(image, "--expect-count", "2"), 0)

    def test_mismatched_count_refuses(self):
        image = build([{"name": n, "types": "cstring"} for n in ("A", "B")])
        self.assertEqual(self.run_patch(image, "--expect-count", "3"), 1)

    def test_unknown_shape_fails_the_command_not_tracebacks(self):
        image = build([{"name": "Odd", "types": "methname"}])
        self.assertEqual(self.run_patch(image), 1)

    def test_truncated_and_non_macho_fail_the_command_not_tracebacks(self):
        for payload in (b"", b"short", b"not-a-macho" + b"\x00" * 32):
            with self.subTest(payload=payload[:12]):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    status = self.run_patch(payload)
                self.assertEqual(status, 1)
                self.assertIn("malformed or unsupported Setup metadata", stderr.getvalue())


if __name__ == "__main__":
    # No CLI argument here; still ignore any, so a stray path is not read as a
    # test name.
    unittest.main(argv=[sys.argv[0]])
