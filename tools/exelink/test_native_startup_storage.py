# SPDX-License-Identifier: MIT
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coffgen import ObjectWriter, REL_DIR32, REL_REL32
from native_startup_storage import ANIMATION, AUDIO, VIDEO, data_object, settings, sidebar, verified_store
from place_reconstructed import Object


class NativeStartupStorageTests(unittest.TestCase):
    def test_settings_move_preserves_the_remaining_relocation(self):
        raw = data_object([
            (".data", 0xC0300040, struct.pack("<III", 1, 1, 0), [AUDIO, VIDEO, "tail"],
             False, [(8, "target", REL_DIR32)]),
        ], {AUDIO: (0, 1), VIDEO: (4, 1), "tail": (8, 1)})
        obj = Object(raw)
        with self.assertRaises(ValueError):
            settings(obj, lambda a, n: bytes(n))
        self.assertEqual(obj.build(), raw)
        result = Object(settings(obj, lambda a, n: struct.pack("<II", 1, 1)))
        self.assertEqual(result.externals[VIDEO].value, 0)
        self.assertEqual(result.externals[AUDIO].value, 4)
        self.assertEqual(result.coff.sections[0].data, struct.pack("<II", 1, 1))
        rest = Object(obj.build())
        self.assertEqual(rest.externals[AUDIO].section, 0)
        self.assertEqual(rest.externals[VIDEO].section, 0)
        self.assertEqual(rest.externals["tail"].value, 0)
        relocation, = rest.coff.sections[0].relocs
        self.assertEqual(relocation.offset, 0)
        self.assertEqual(rest.coff.by_index[relocation.symbol].name, "target")

    def test_sidebar_requires_the_compiled_name_and_its_only_relocation(self):
        literal = b"SDWRNANM.SHP\0"
        def read(address, size):
            return {0x00833674: struct.pack("<I", 0x00833688), 0x00833688: literal}[address][:size]

        def make(extra=(), value=literal):
            return Object(data_object([
                (".data", 0xC0300040, bytes(8), [ANIMATION], False, [(4, "name", REL_DIR32), *extra]),
                (".data", 0xC0301040, value, ["name"], True),
            ], {ANIMATION: (4, 1), "name": (0, 2)}))

        with self.assertRaises(ValueError):
            sidebar(make(value=b"WRONG.SHP\0"), read)
        with self.assertRaises(ValueError):
            sidebar(make(extra=[(0, "name", REL_DIR32)]), read)
        source = make()
        placed = Object(sidebar(source, read))
        self.assertEqual([s.data for s in placed.coff.sections], [bytes(4), literal])
        self.assertEqual([s.data for s in Object(source.build()).coff.sections], [bytes(4), b""])
        self.assertEqual(placed.coff.sections[0].relocs[0].symbol, placed.externals["name"].index)

    def test_store_requires_one_absolute_relocation_and_an_exact_target(self):
        def check(kind=REL_DIR32, addend=0, target=0x00840A6C, extra=()):
            writer = ObjectWriter()
            code = b"\xa2" + struct.pack("<I", addend) + b"\x6a\0" + bytes(4)
            writer.add_code_comdat(["_WinMain@16"], len(code), fill=code,
                                   relocs=[(1, VIDEO, kind), *extra])
            original = b"\xa2" + struct.pack("<I", target) + b"\x6a\0"
            return verified_store(Object(writer.build()), {"_WinMain@16": 0x006BC0E1},
                                  lambda a, n: original[:n])

        self.assertTrue(check())
        self.assertFalse(check(kind=REL_REL32))
        self.assertFalse(check(addend=1))
        self.assertFalse(check(target=0x00840A70))
        self.assertFalse(check(extra=[(7, VIDEO, REL_DIR32)]))
