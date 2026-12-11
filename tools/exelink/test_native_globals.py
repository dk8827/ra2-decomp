# SPDX-License-Identifier: MIT
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coffgen import ObjectWriter, REL_DIR32
from native_globals import (BEGIN, END, RETAIL_LITERALS, STRING_BSS, WIDE,
                            load_layout, retire_wide, verified_origins)
from place_reconstructed import Object


CATALOGUE = Path(__file__).resolve().parents[2] / "data/native_globals_layout.csv"


def string_object(payload, labels):
    writer = ObjectWriter()
    writer.sections.extend([
        (".bss", STRING_BSS, payload, labels, True, []),
        (".data", 0xC0300040, bytes(4), [], False, [(0, WIDE, REL_DIR32)]),
    ])
    raw = bytearray(writer.build())
    struct.pack_into("<I", raw, 40, 0)  # Real BSS has no on-disk contents.
    table, = struct.unpack_from("<I", raw, 8)
    for n in range(len(labels)):
        struct.pack_into("<H", raw, table + (n + 2) * 18 + 14, 0)
    return Object(raw)


class NativeGlobalsTests(unittest.TestCase):
    def test_proven_definitions_and_literal_origins(self):
        layout = load_layout(CATALOGUE)
        self.assertEqual(len(layout), 137)
        rows = [(".bss", a, w, n, "bss", "globals.obj")
                for n, (_, a, w) in layout.items() if BEGIN <= a < END]
        rows += [(".bss", a, 1, n, "bss", "literal.obj") for n, a in RETAIL_LITERALS.items()]
        self.assertTrue(verified_origins(layout, {"symbols": rows}))
        self.assertFalse(verified_origins(layout, {"symbols": rows[:-1]}))
        extra = (".bss", 0x00A80240, 4, "_unnamed", "bss", "other.obj")
        self.assertFalse(verified_origins(layout, {"symbols": rows + [extra]}))

    def test_overlapping_width_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / CATALOGUE.name
            text = CATALOGUE.read_text()
            changed = text.replace(",008B40E0,3\n", ",008B40E0,24\n")
            self.assertNotEqual(text, changed)
            path.write_text(changed)
            self.assertEqual(load_layout(path), {})

    def test_wide_literal_release_preserves_relocation_symbol(self):
        obj = string_object(bytes(2), [WIDE])
        literal = obj.externals[WIDE]
        self.assertTrue(retire_wide(obj, literal))
        result = Object(obj.build())
        self.assertEqual(result.externals[WIDE].section, 0)
        self.assertEqual(result.externals[WIDE].index, literal.index)
        self.assertEqual(result.relocations[1], [(0, literal.index, REL_DIR32)])
        self.assertEqual(result.data[0], b"")

    def test_refuses_literal_with_unrelated_storage(self):
        for payload, labels in [(bytes(4), [WIDE]), (bytes(2), [WIDE, "_other"])]:
            obj = string_object(payload, labels)
            self.assertFalse(retire_wide(obj, obj.externals[WIDE]))
            self.assertEqual(obj.data[0], payload)
            self.assertNotEqual(obj.externals[WIDE].section, 0)
