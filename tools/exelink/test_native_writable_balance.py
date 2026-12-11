# SPDX-License-Identifier: MIT
"""Check that reordering the Init buffers preserves surrounding storage."""
import struct
import unittest

from coffgen import ObjectWriter, read_symbols
from native_writable_balance import BUFFERS, restore
from place_reconstructed import Object


def object_with_buffers(extra=None):
    first = 8
    offsets = {"_before": 0, "_after": first + 640}
    at = first
    for index in (3, 1, 0, 2):
        name, _, width = BUFFERS[index]
        offsets[name] = at
        at += width
    if extra is not None:
        offsets["_extra"] = extra
    writer = ObjectWriter()
    writer.sections.append((".bss", 0xC0400080, bytes(first + 648), list(offsets), False))
    raw = bytearray(writer.build())
    table, = struct.unpack_from("<I", raw, 8)
    for index, name, *_ in read_symbols(raw):
        if name in offsets:
            struct.pack_into("<I", raw, table + index * 18 + 8, offsets[name])
            struct.pack_into("<H", raw, table + index * 18 + 14, 0)
    return bytes(raw)


class InitBuffersTests(unittest.TestCase):
    def setUp(self):
        self.rows = [(va, width, name, "init.obj") for name, va, width in BUFFERS]

    def test_changes_only_offsets_of_the_complete_buffer_run(self):
        source = object_with_buffers()
        ordered = Object(restore(source, self.rows))
        self.assertEqual([ordered.externals[name].value for name, _, _ in BUFFERS],
                         [8, 136, 264, 392])
        self.assertEqual(ordered.externals["_before"].value, 0)
        self.assertEqual(ordered.externals["_after"].value, 648)
        self.assertEqual(ordered.coff.sections[0].data, Object(source).coff.sections[0].data)

    def test_rejects_a_definition_inside_the_buffer_run(self):
        with self.assertRaisesRegex(ValueError, "includes another definition"):
            restore(object_with_buffers(extra=64), self.rows)

    def test_requires_every_original_message_placement(self):
        with self.assertRaisesRegex(ValueError, "missing Init message placement"):
            restore(object_with_buffers(), self.rows[:-1])
