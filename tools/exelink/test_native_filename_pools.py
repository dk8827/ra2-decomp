# SPDX-License-Identifier: MIT
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coff import CoffObject
from coffgen import CLASS_STATIC, ObjectWriter, REL_DIR32, read_symbols
from native_filename_pools import WRITABLE_STRING, literals, match_pool, retire_copies
from native_vendor_string import ADDRESS, LITERAL, VENDOR, bind


NAMES = ("??_C@first", "??_C@second")
PAYLOADS = (b"aa\0", b"bcde\0")
RUN = [(name, data) for name, data in zip(NAMES, PAYLOADS)]
CD = b"aa\0\0bcde\0\0\0\0"


def fixture(order, *, reference=False):
    writer = ObjectWriter()
    for i in order:
        writer.sections.append((".data", WRITABLE_STRING, PAYLOADS[i], [NAMES[i]], True))
    if reference:
        writer.sections.append((".text", 0x60300020, bytes(4), ["_load"], False, [(0, NAMES[0], REL_DIR32)]))
    raw = bytearray(writer.build())
    table, = struct.unpack_from("<I", raw, 8)
    for index, name, *_ in read_symbols(raw):
        if name in NAMES:
            struct.pack_into("<H", raw, table + 18*index + 14, 0)
    return raw


class OptionsNativeOrderTests(unittest.TestCase):
    def test_rebases_movie_relocations_and_removes_only_verified_alignment(self):
        import struct
        from coffgen import REL_DIR32, read_symbols
        from native_filename_pools import WRITABLE_STRING
        from native_filename_pools import order_options
        from place_reconstructed import Object
        from native_rules_data import section_by_name

        writer = ObjectWriter()
        fields = bytes(range(132))
        strings = [b"Name:SovFinalMovie\0"] + [b"a" * 15 + b"\0"] * 17 + [b"b" * 11 + b"\0"] * 15
        strings.extend([b"A00_F00E\0", b"WinHotkeys\0"])
        offsets = [0, 4] + [base + row * 12 + extra for base in (16, 128)
                            for row in range(8) for extra in (0, 4)]
        fixups = [(136 + at, f"??_C@{i}", REL_DIR32) for i, at in enumerate(offsets)]
        writer.sections.append((".data", 0xC0400040, fields + bytes(240), [], False, fixups))
        for i, text in enumerate(strings):
            writer.sections.append((".data", WRITABLE_STRING, text, [f"??_C@{i}"], True))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        for index, name, *_ in read_symbols(raw):
            if name.startswith("??_C@"):
                struct.pack_into("<H", raw, table + 18 * index + 14, 0)
        obj = Object(raw)
        obj.add_symbol("_?_adjust@?1??Normalize_Delay@OptionsClass@@QBEHH@Z@4PAY07HA", 0, 1, 0, CLASS_STATIC)
        obj.add_symbol("_?current_selection@?1??Hotkey_Dialog_Proc@@YGHPAUHWND__@@IIJ@Z@4HA", 128, 1, 0, CLASS_STATIC)
        for name, offset in (("Common", 136), ("Allied", 152), ("Soviet", 264)):
            obj.add_symbol(f"?{name}@MovieUnlockableInfo@@2PAU1@A", offset, 1, 0, CLASS_STATIC)
        raw = obj.build()
        pointers = {0x810000 + i * 32: text for i, text in enumerate(strings[:-1])}
        movie = bytearray(236)
        for offset, pointer in zip(offsets, pointers):
            struct.pack_into("<I", movie, offset, pointer)
        pool = b"".join(x + bytes(-len(x) % 4) for x in strings[-1:] + strings[:-2])

        def read(address, size):
            if 0x00832C20 <= address < 0x00832D0C:
                start = address - 0x00832C20
                return movie[start:start + size]
            if address == 0x00832D90:
                return pool[:size]
            if address == 0x00832D0C:
                return fields
            return pointers[address][:size]

        ordered = order_options(raw, read)
        section = section_by_name(Object(ordered), ".data")
        self.assertEqual(section.data, bytes(236) + fields)
        self.assertEqual([r.offset for r in section.relocs], offsets)
        self.assertEqual(Object(ordered).coff.sections[1].data, strings[-1])
        self.assertEqual(order_options(ordered, read), ordered)
        pointers[0x810000] = bytes(20)
        self.assertEqual(order_options(raw, read), raw)


class FilenamePoolTests(unittest.TestCase):
    def test_dialog_literals_move_as_verified_sections(self):
        from native_filename_pools import order_dialog_literals
        writer = ObjectWriter()
        parts = (b"ComboDropWin\0", b"msctls_hotkey32\0", b"c%ce_i.pcx\0", "...\0".encode("utf-16le"),
                 b"Scrollbar\0", b"Dropd=%p  Master=%p  Dlg=%p\0", b"ComboBox dropdown windata = NULL\n\0",
                 b"intervening\0", b"Looping movie\n\0")
        addresses = (0x008357A0, 0x00835804, 0x00835968, 0x008357D8, 0x008357B0, 0x008357BC, 0x008357E0,
                     0x00835980, 0x00835958)
        retail = {a: s + bytes(-len(s) % 4) for a, s in zip(addresses, parts)}
        for i, payload in enumerate(parts):
            writer.sections.append((".data", WRITABLE_STRING, payload, [f"??_C@{i}"], True))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        for index, name, *_ in read_symbols(raw):
            if name.startswith("??_C@"):
                struct.pack_into("<H", raw, table + 18 * index + 14, 0)
        def read(address, size):
            return retail[address][:size]

        ordered = order_dialog_literals(raw, read)
        self.assertEqual([s.data for s in CoffObject(ordered).sections], [parts[i] for i in (0, 4, 5, 3, 6, 1, 8, 2, 7)])
        self.assertEqual(order_dialog_literals(ordered, read), ordered)
        # A mismatched final byte keeps the dropdown in its original position.
        retail[0x008357E0] = retail[0x008357E0][:-1] + b"!"
        fallback = order_dialog_literals(raw, read)
        self.assertEqual([s.data for s in CoffObject(fallback).sections],
                         [parts[i] for i in (0, 4, 5, 3, 1, 8, 2, 6, 7)])
        retail[0x008357B0] = b"Scrollbar\0\0!"
        self.assertEqual(order_dialog_literals(raw, read), raw)

    def test_requires_complete_retail_run_including_alignment(self):
        available = literals(fixture((0, 1)))
        self.assertEqual(match_pool(available, NAMES[0], 100, 112, 2, lambda *_: CD), RUN)
        self.assertEqual(match_pool(available, NAMES[0], 100, 112, 2, lambda *_: b"X"+CD[1:]), [])
        self.assertEqual(match_pool(available, NAMES[0], 100, 112, 2, lambda *_: CD[:-1]+b"X"), [])
        different = literals(fixture((1, 0)))
        self.assertEqual(match_pool(different, NAMES[0], 100, 112, 2, lambda *_: CD), [])

    def test_retires_copies_without_changing_reference_indices(self):
        raw = fixture((1, 0), reference=True)
        before = CoffObject(raw)
        edited = CoffObject(retire_copies(raw, RUN))
        self.assertEqual([s.data for s in edited.sections], [b"", b"", bytes(4)])
        fixup, = before.sections[2].relocs
        self.assertEqual(edited.sections[2].relocs, before.sections[2].relocs)
        self.assertEqual(edited.by_index[fixup.symbol].name, NAMES[0])
        self.assertEqual(edited.by_index[fixup.symbol].section, 0)

    def test_rejects_an_absent_or_different_duplicate(self):
        self.assertIsNone(retire_copies(fixture((0,)), RUN))
        self.assertIsNone(retire_copies(fixture((0, 1)), [(NAMES[0], b"zz\0")]))


class VendorStringTests(unittest.TestCase):
    def test_binds_operand_and_retires_the_last_literal_definition(self):
        writer = ObjectWriter()
        payload = b"Not available\0"
        start = 0x00401000
        code = b"\x8b\x0d" + bytes(4) + b"\x8b\xc8"
        writer.sections.append((".data", WRITABLE_STRING, payload, [LITERAL], True))
        writer.sections.append((".text", 0x60300020, code, ["_log"], False, [(2, LITERAL, REL_DIR32)]))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        for i, name, *_ in read_symbols(raw):
            if name == LITERAL:
                struct.pack_into("<H", raw, table + 18 * i + 14, 0)

        sites = (("_log", start + 2),)
        starts = {"_log": start}
        witness = code[:2] + struct.pack("<I", ADDRESS) + code[6:]
        edited = CoffObject(bind(raw, sites, starts, lambda *_: witness, payload))
        literal, function = edited.sections
        self.assertEqual(literal.data, b"")
        self.assertEqual(function.data, code)
        operand, = function.relocs
        self.assertEqual(edited.by_index[operand.symbol].name, VENDOR)
        self.assertNotIn(LITERAL, {s.name for s in edited.symbols})
        with self.assertRaisesRegex(ValueError, "unexpected operands"):
            bind(raw, sites, starts, lambda *_: code, payload)
