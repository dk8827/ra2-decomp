# SPDX-License-Identifier: MIT
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coffgen import CLASS_EXTERNAL, CLASS_STATIC, ObjectWriter, REL_DIR32, REL_REL32
from native_startup_storage import (ANIMATION, AUDIO, CONTROL_SITES, VIDEO, data_object, order_owner,
                                    settings, sidebar, verified_store)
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

    def test_owner_requires_the_state_and_its_exact_users(self):
        pcx, shp = b"dbak6440.pcx\0", b"SDWRNANM.SHP\0"
        slots = {0: "_?min_update_rect@1", 8: "_?was_in_focus@1", 9: "_?_prev_state@1",
                 12: "?DAT_00833654@@3PBDB"}
        point = struct.pack("<II", 0xffffff, 0xffffff)
        state = struct.pack("<I", 1) + point + struct.pack("<I", 0x75)
        retail = {0x00833654: struct.pack("<I", 0x008336FC), 0x008336FC: pcx,
                  0x00833678: state, 0x00833688: shp}
        starts = {}
        for _, name, target, sites in CONTROL_SITES:
            starts[name] = min(starts.get(name, sites[0]), sites[0])
            retail.update({address: struct.pack("<I", target) for address in sites})

        def make(extra=False, y=4, picture=pcx):
            offsets = {n: (i, 1) for i, n in slots.items()}
            offsets["pcx"] = (0, 2)
            sections = [
                (".data", 0xC0400040, point + b"\x01\x75" + bytes(6), list(slots.values()),
                 False, [(12, "pcx", REL_DIR32)]),
                (".data", 0xC0301040, picture, ["pcx"], True),
            ]
            for name, start in starts.items():
                code = bytearray(0x1800)
                refs = []
                for slot, fn, target, sites in CONTROL_SITES:
                    if fn == name:
                        for addr in sites:
                            refs.append((addr - start, slots[slot], REL_DIR32))
                            if target == 0x00833680:
                                struct.pack_into("<I", code, addr - start, y)
                if extra:
                    refs.append((len(code) - 4, slots[0], REL_DIR32))
                sections.append((".text", 0x60501020, bytes(code), [name], True, refs))
            obj = Object(data_object(sections, offsets))
            for i in (0, 8, 9):
                obj.records[obj.externals[slots[i]].index][16] = CLASS_STATIC
            obj.add_symbol(ANIMATION, 0, 0, 0, CLASS_EXTERNAL)
            return Object(obj.build())

        animation = data_object([
            (".data", 0xC0300040, bytes(4), [ANIMATION], False, [(0, "name", REL_DIR32)]),
            (".data", 0xC0300040, shp, ["name"], False),
        ], {ANIMATION: (0, 1), "name": (0, 2)})
        for obj, data in ((make(extra=True), retail), (make(y=0), retail),
                          (make(picture=b"dbak6400.pcx\0"), retail),
                          (make(), {**retail, 0x00833678: bytes(16)})):
            before = obj.build()
            with self.assertRaises(ValueError):
                order_owner(obj, animation, starts, lambda a, n: data[a][:n])
            self.assertEqual(obj.build(), before)
        obj = make()
        order_owner(obj, animation, starts, lambda a, n: retail[a][:n])
        out = Object(obj.build())
        section = out.coff.sections[0]
        self.assertEqual(section.data, bytes(8) + state + shp)
        self.assertEqual([(r.offset, out.coff.by_index[r.symbol].name) for r in section.relocs],
                         [(0, "pcx"), (4, "name")])
        self.assertEqual(out.externals[ANIMATION].value, 4)
        self.assertEqual(out.externals["name"].value, 24)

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
