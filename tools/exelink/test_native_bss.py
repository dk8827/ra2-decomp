# SPDX-License-Identifier: MIT
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coff import CoffObject
from coffgen import ObjectWriter, REL_DIR32, read_symbols
from native_bss import (PLAYER_NEXT, PLAYER_STORAGE, PLAYER_WINDOW, RULES_WINDOWS, block_entries,
                        globals_neighbors, globals_outlist, globals_window, order_data_only, order_rules_windows, order_surface_storage,
                        reorder, reorder_player_storage, stage)

BINDINGS = {"_first": (0x900004, 4), "_second": (0x900000, 4)}


def fixture(target="_first", first_size=4, extra_comdat=False):
    writer = ObjectWriter()
    writer.sections.extend((
        (".bss", 0xC0300080, bytes(first_size + 4), ["_first", "_second"], False),
        (".text", 0x60500020, bytes(4), ["_use"], False, [(0, target, REL_DIR32)]),
    ))
    if extra_comdat:
        name = extra_comdat if isinstance(extra_comdat, str) else "_empty_literal"
        writer.sections.append((".bss", 0xC0301080, bytes(1), [name], True))
    raw = bytearray(writer.build())
    table, = struct.unpack_from("<I", raw, 8)
    struct.pack_into("<I", raw, 40, 0)  # uninitialized section has no file-backed bytes
    if extra_comdat:
        struct.pack_into("<I", raw, 120, 0)
    for index, name, *_ in read_symbols(raw):
        if name in BINDINGS:
            struct.pack_into("<IH", raw, table + 18 * index + 8, first_size if name == "_second" else 0, 1)
        if name in BINDINGS or name == extra_comdat:
            struct.pack_into("<H", raw, table + 18 * index + 14, 0)
    return bytes(raw)


class NativeBSSTests(unittest.TestCase):
    def test_neighbor_pairs_preserve_anchors_and_relocations(self):
        from native_bss import NEIGHBOR_PAIRS, order_neighbors
        for owner, pair in NEIGHBOR_PAIRS.items():
            with self.subTest(owner=owner):
                size, source, move, target, peer, anchor = pair
                width = abs(anchor - move)
                fixed = target + anchor - move
                slots = {"_move": source, "_peer": target, "_fixed": fixed}
                rows = [(move, width, "_move"), (peer, width, "_peer"), (anchor, width, "_fixed")]
                for offset in range(0, size, width):
                    if offset not in slots.values():
                        name = "_filler%d" % offset
                        slots[name] = offset
                        rows.append((0x900000 + offset, min(width, size - offset), name))
                writer = ObjectWriter()
                writer.sections.extend((
                    (".bss", 0xC0400080, bytes(size), list(slots), False),
                    (".text", 0x60500020, bytes(4), ["_use"], False, [(0, "_move", REL_DIR32)]),
                ))
                raw = bytearray(writer.build())
                table, = struct.unpack_from("<I", raw, 8)
                struct.pack_into("<I", raw, 40, 0)
                for i, name, *_ in read_symbols(raw):
                    if name in slots:
                        struct.pack_into("<I", raw, table + 18 * i + 8, slots[name])
                        struct.pack_into("<H", raw, table + 18 * i + 14, 0)
                raw = bytes(raw)
                ordered = order_neighbors(raw, rows, pair)
                before, after = CoffObject(raw), CoffObject(ordered)
                self.assertEqual(before.sections, after.sections)
                self.assertEqual({s.name: s.value for s in after.symbols if s.name in slots},
                                 dict(slots, _move=target, _peer=source))
                self.assertEqual(order_neighbors(ordered, rows, pair), ordered)
                self.assertEqual(order_neighbors(raw, rows[:2] + rows[3:], pair), raw)
                self.assertEqual(order_neighbors(raw, [(move, width - 1, "_move")] + rows[1:], pair), raw)
                self.assertEqual(order_neighbors(raw, rows, (size + 8, *pair[1:])), raw)

    def test_nullmgr_geometry_preserves_the_separate_empty_literal(self):
        from native_bss import EMPTY_STRING, GEOMETRY_RUNS, order_geometry
        spec = GEOMETRY_RUNS["nullmgr.obj"]
        base, size = spec[:2]
        cd = [0, 8, 24, 104, 112, 128, 136, 144, 160, 168, 176, 184, 196, 200, 208, 212]
        widths = [8, 16, 80, 8, 8, 8, 8, 16, 8, 8, 8, 12, 4, 8, 4, 4]
        before = [0, 8, 24, 104, 112, 120, 200, 128, 144, 152, 160, 168, 208, 184, 212, 192]
        expected = [0, 8, 24, 104, 200, 112, 120, 128, 144, 152, 160, 168, 212, 184, 192, 196]
        names = ["_field%d" % va for va in cd]
        entries = [(base + va, w, name) for va, w, name in zip(cd, widths, names)]
        slots = dict(zip(names, before))
        writer = ObjectWriter()
        writer.sections.extend((
            (".bss", 0xC0400080, bytes(size), names, False),
            (".bss", 0xC0301080, bytes(1), [EMPTY_STRING], True),
        ))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        for off in (40, 80):
            struct.pack_into("<I", raw, off, 0)
        for i, name, *_ in read_symbols(raw):
            if name in slots:
                struct.pack_into("<I", raw, table + 18 * i + 8, slots[name])
            if name in slots or name == EMPTY_STRING:
                struct.pack_into("<H", raw, table + 18 * i + 14, 0)
        raw = bytes(raw)
        ordered = order_geometry(raw, entries, spec)
        obj = CoffObject(ordered)
        self.assertEqual(obj.sections, CoffObject(raw).sections)
        self.assertEqual({s.name: s.value for s in obj.symbols if s.name in slots}, dict(zip(names, expected)))
        self.assertEqual(order_geometry(ordered, entries, spec), ordered)
        # A different gap between CELL_LEPTON_DIAG and RAD_60 is not supported.
        changed = entries[:4] + [(base + 112, 4, names[4])] + entries[5:]
        self.assertEqual(order_geometry(raw, changed, spec), raw)

    def test_geometry_runs_preserve_retained_slots_and_relocations(self):
        from native_bss import GEOMETRY_RUNS, order_geometry
        spec = GEOMETRY_RUNS["_rtti.obj"]
        base, size = spec[:2]
        cd = [0, 8, 24, 32, 40, 48, 56, 72, 80, 88, 96, 108, 112, 120]
        widths = [8, 16, 8, 8, 8, 8, 16, 8, 8, 8, 12, 4, 8, 4]
        before = [16, 32, 48, 56, 8, 64, 72, 24, 0, 88, 96, 120, 112, 124]
        expected = [16, 24, 40, 48, 56, 64, 72, 88, 96, 104, 0, 12, 112, 124]
        names = ["_entry%d" % a for a in cd]
        entries = [(base + a, w, name) for a, w, name in zip(cd, widths, names)]
        slots = dict(zip(names, before))
        writer = ObjectWriter()
        writer.sections.extend((
            (".bss", 0xC0400080, bytes(size), names, False),
            (".text", 0x60500020, bytes(4), ["_use"], False, [(0, names[10], REL_DIR32)]),
        ))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        struct.pack_into("<I", raw, 40, 0)
        for i, name, *_ in read_symbols(raw):
            if name in slots:
                struct.pack_into("<I", raw, table + 18 * i + 8, slots[name])
                struct.pack_into("<H", raw, table + 18 * i + 14, 0)
        raw = bytes(raw)
        ordered = order_geometry(raw, entries, spec)
        obj = CoffObject(ordered)
        self.assertEqual(CoffObject(raw).sections, obj.sections)
        self.assertEqual({s.name: s.value for s in obj.symbols if s.name in slots}, dict(zip(names, expected)))
        self.assertEqual(order_geometry(ordered, entries, spec), ordered)
        self.assertEqual(order_geometry(raw, entries[:-1], spec), raw)
        self.assertEqual(order_geometry(raw, [(base, 12, names[0])] + entries[1:], spec), raw)
        self.assertEqual(order_geometry(raw, entries, (*spec[:3], {0: 24}, spec[4])), raw)

    def test_cell_table_alignment_and_fixed_window_bounds(self):
        from native_bss import order_window
        writer = ObjectWriter()
        slots = {"_head": 0, "_later": 8, "_cells": 12, "_first": 28, "_tail": 32}
        writer.sections.append((".bss", 0xC0400080, bytes(40), list(slots), False))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        struct.pack_into("<I", raw, 40, 0)
        for i, name, *_ in read_symbols(raw):
            if name in slots:
                struct.pack_into("<I", raw, table + 18 * i + 8, slots[name])
                struct.pack_into("<H", raw, table + 18 * i + 14, 0)
        raw = bytes(raw)
        rows = [(0x900000, 8, "_head"), (0x90001C, 4, "_later"), (0x90000C, 16, "_cells"),
                (0x900008, 4, "_first"), (0x900020, 8, "_tail")]
        run = (40, 8, 32, 3, 0x90001C, 0x900008)
        obj = CoffObject(order_window(raw, rows, run))
        self.assertEqual(len(obj.sections[0].data), 40)
        self.assertEqual({s.name: s.value for s in obj.symbols if s.name in slots},
                         {"_head": 0, "_first": 8, "_cells": 12, "_later": 28, "_tail": 32})
        self.assertEqual(order_window(raw, rows[:-1], run), raw)
        self.assertEqual(order_window(raw, rows, (*run[:-1], 0x90000C)), raw)
        self.assertEqual(order_window(raw, rows + rows[:1], run), raw)

    def test_places_the_globals_vector_before_the_queue(self):
        raw = bytearray(fixture(first_size=8))
        table, = struct.unpack_from("<I", raw, 8)
        section = next(index for index, name, *_ in read_symbols(raw) if name == ".bss")
        struct.pack_into("<I", raw, 20 + 16, 32)
        struct.pack_into("<I", raw, table + 18 * (section + 1), 32)
        raw = bytes(raw)
        with patch("native_bss.GLOBALS_NEIGHBORS", ((0x008B41E0, 24, "left"),)):
            entries = [(0x008B41F8, 8, "_first"), (0x008B41E0, 24, "_second")]
            fixed = globals_neighbors(raw, entries)
            self.assertEqual({s.name: s.value for s in CoffObject(fixed).symbols if s.name in BINDINGS},
                             {"_second": 0, "_first": 24})
            self.assertEqual(globals_neighbors(raw, [entries[0], (0x008B41E0, 16, "_second")]), raw)

    def test_adjacent_globals_keep_their_storage_and_relocations(self):
        raw = bytearray(fixture(first_size=8))
        symbol_table, = struct.unpack_from("<I", raw, 8)
        struct.pack_into("<I", raw, 20 + 16, 16)
        section_symbol = next(index for index, name, *_ in read_symbols(raw) if name == ".bss")
        struct.pack_into("<I", raw, symbol_table + 18 * (section_symbol + 1), 16)
        raw = bytes(raw)
        entries = [(0x900008, 8, "_first"), (0x900000, 8, "_second")]
        with patch("native_bss.GLOBALS_NEIGHBORS", ((0x900000, 8, "left"),)):
            placed = globals_neighbors(raw, entries)
            self.assertNotEqual(placed, raw)
            self.assertEqual(CoffObject(placed).sections, CoffObject(raw).sections)
            self.assertEqual({s.name: s.value for s in CoffObject(placed).symbols if s.name in BINDINGS},
                             {"_second": 0, "_first": 8})
            self.assertEqual(globals_neighbors(placed, entries), placed)
            self.assertEqual(globals_neighbors(raw, entries[:1]), raw)
            self.assertEqual(globals_neighbors(raw, [entries[0], (0x900000, 4, "_second")]), raw)

    def test_places_eight_byte_global_after_vector(self):
        raw = bytearray(fixture(first_size=8))
        table, = struct.unpack_from("<I", raw, 8)
        section = next(index for index, name, *_ in read_symbols(raw) if name == ".bss")
        struct.pack_into("<I", raw, 20 + 16, 32)
        struct.pack_into("<I", raw, table + 18 * (section + 1), 32)
        raw = bytes(raw)
        entries = [(0x900018, 8, "_first"), (0x900000, 24, "_second")]
        with patch("native_bss.GLOBALS_NEIGHBORS", ((0x900000, 24, "right"),)):
            placed = globals_neighbors(raw, entries)
            self.assertEqual({s.name: s.value for s in CoffObject(placed).symbols if s.name in BINDINGS},
                             {"_second": 0, "_first": 24})
            self.assertEqual(globals_neighbors(placed, entries), placed)
            self.assertEqual(globals_neighbors(raw, [(0x900018, 4, "_first"), entries[1]]), raw)

    def test_player_window_preserves_neighbour_and_relocation_indices(self):
        names = [*PLAYER_STORAGE, PLAYER_NEXT]
        writer = ObjectWriter()
        writer.sections.extend((
            (".bss", 0xC0400080, bytes(64), names, False),
            (".text", 0x60500020, bytes(4), ["_use"], False, [(0, names[0], REL_DIR32)]),
        ))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        struct.pack_into("<I", raw, 40, 0)
        offsets = {name: offset + 8 for name, (_, _, offset) in PLAYER_STORAGE.items()}
        offsets[PLAYER_NEXT] = 40
        indices = {}
        for i, name, _, _, _, _ in read_symbols(raw):
            if name in offsets:
                struct.pack_into("<IHH", raw, table + 18 * i + 8, offsets[name], 1, 0)
                indices[name] = i
        begin, end = PLAYER_WINDOW
        rows = [(address, width, name, "globals.obj") for name, (address, width, _) in PLAYER_STORAGE.items()]
        rows.append((end, 24, PLAYER_NEXT, "globals.obj"))
        before = bytes(raw)
        updated = reorder_player_storage(before, rows)
        after = CoffObject(updated)
        self.assertNotEqual(before, updated)
        self.assertEqual(after.sections, CoffObject(before).sections)
        self.assertEqual({s.name: (s.index, s.value) for s in after.symbols if s.name in offsets},
                         {**{n: (indices[n], a - begin + 8) for n, (a, _, _) in PLAYER_STORAGE.items()},
                          PLAYER_NEXT: (indices[PLAYER_NEXT], 40)})
        self.assertEqual(reorder_player_storage(before, rows[:-1]), before)
        self.assertEqual(reorder_player_storage(before, [*rows, (begin, 1, "_collision", "other.obj")]), before)
        struct.pack_into("<I", raw, table + 18 * indices[names[0]] + 8, 31)
        self.assertEqual(reorder_player_storage(bytes(raw), rows), bytes(raw))


    def test_reorders_symbols_with_same_section_and_relocation(self):
        original = fixture()
        raw = reorder(original, BINDINGS)
        before, after = CoffObject(original), CoffObject(raw)
        self.assertEqual(len(raw), len(original))
        self.assertEqual(before.sections, after.sections)
        definitions = {sym.name: (sym.index, sym.section, sym.value) for sym in after.symbols}
        first, second = (next(s for s in before.symbols if s.name == k) for k in BINDINGS)
        self.assertEqual(definitions[first.name], (first.index, first.section, 4))
        self.assertEqual(definitions[second.name], (second.index, second.section, 0))

    def test_rules_windows_use_retail_order_and_preserve_surrounding_slots(self):
        slots = [("_prefix", 0, 144), ("_middle", 264, 176)]
        for start, members in RULES_WINDOWS:
            for name, width in members:
                slots.append((name, start, width))
                start += width

        writer = ObjectWriter()
        writer.sections.append((".bss", 0xC0400080, bytes(560),
                                [name for name, _, _ in slots], False))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        struct.pack_into("<I", raw, 40, 0)
        offsets = {name: offset for name, offset, _ in slots}
        for index, name, *_ in read_symbols(raw):
            if name in offsets:
                struct.pack_into("<IHH", raw, table + 18 * index + 8, offsets[name], 1, 0)
        original = bytes(raw)
        bindings = {name: (0x900000 + offset, width) for name, offset, width in slots}
        # Move an eight-byte value ahead of AIINI, and put the slope before RA2MDINI.
        bindings["_LEPTONS_PER_PIXEL"] = (0x901000, 8)
        bindings["_CELL_SLOPE_ANGLE"] = (0x9001B0, 8)
        bindings["?RA2MDINI@@3VCCINIClass@@A"] = (0x9001B8, 88)
        updated = order_rules_windows(original, bindings)
        result = CoffObject(updated)
        positions = {sym.name: sym.value for sym in result.symbols}
        self.assertEqual(result.sections, CoffObject(original).sections)
        self.assertEqual([positions[n] for n in ("_prefix", "_middle", "_LEPTONS_PER_PIXEL",
                                                 "_CELL_SLOPE_ANGLE", "?RA2MDINI@@3VCCINIClass@@A")],
                         [0, 264, 256, 440, 448])
        self.assertEqual(order_rules_windows(updated, bindings), updated)
        self.assertEqual(order_rules_windows(original, {**bindings, "_COORD_NONE": (0x900098, 12)}),
                         original)

    def test_leaves_an_uninitialised_comdat_unchanged(self):
        original = fixture(extra_comdat=True)
        bindings = {**BINDINGS, "_first": (0x90000C, 4)}
        reordered = reorder(original, bindings, (0x900000, 0x900010, 8), ((0x900004, 0x90000C),))
        self.assertNotEqual(reordered, original)
        self.assertEqual(CoffObject(reordered).sections[1:], CoffObject(original).sections[1:])

    def test_geometry_runs_preserve_size_and_anchors(self):
        from native_bss import order_geometry_block

        begin = 0x008A0758
        widths = [8, 16, 8, 8, 8, 8, 16, 8, 8, 8, 12, 4, 8, 4]
        rows = [(begin + sum(widths[:i]), width, "_field%d" % i) for i, width in enumerate(widths)]
        for input_slots, expected in [
                ([16, 32, 48, 88, 8, 112, 72, 24, 0, 56, 96, 120, 64, 124],
                 [16, 24, 40, 48, 56, 64, 72, 88, 96, 104, 112, 124, 0, 8]),
                ([16, 24, 40, 88, 8, 112, 48, 64, 0, 72, 96, 120, 80, 124],
                 [96, 104, 120, 88, 72, 80, 0, 16, 24, 32, 40, 52, 56, 64])]:
            names = [n for _, _, n in rows]
            writer = ObjectWriter()
            writer.sections.append((".bss", 0xC0400080, bytes(128), names, False))
            raw = bytearray(writer.build())
            table, = struct.unpack_from("<I", raw, 8)
            struct.pack_into("<I", raw, 40, 0)
            for index, name, *_ in read_symbols(raw):
                if name in names:
                    struct.pack_into("<IhH", raw, table + 18 * index + 8, input_slots[names.index(name)], 1, 0)
            raw = bytes(raw)
            result = order_geometry_block(raw, rows, begin)
            values = {s.name: s.value for s in CoffObject(result).symbols}
            self.assertEqual([values[n] for n in names], expected)
            self.assertEqual(CoffObject(raw).sections, CoffObject(result).sections)
            self.assertEqual(order_geometry_block(result, rows, begin), result)
            self.assertEqual(order_geometry_block(raw, rows, begin + 8), raw)
            self.assertEqual(order_geometry_block(raw, rows[:-1], begin), raw)

    def test_surface_channels_keep_full_bss_and_reference(self):
        from native_bss import order_surface_colors

        for grouped in (False, True):
            with self.subTest(grouped=grouped):
                # The color run has eight DWORDs, three WORDs and two flags.
                slots = {0x008A0DC8: (1232, 4), 0x008A0DCC: (1224, 4),
                         0x008A0DEE: (1116, 1), 0x008A0DEF: (1172, 1)}
                slots.update({0x008A0DD0 + i: (1236 + i, 4) for i in range(0, 24, 4)})
                slots.update({0x008A0DE8 + i: (1260 + i, 2) for i in range(0, 6, 2)})
                slots.update({0x008A0980: (88, 1028), 0x008A0DB0: (1184, 12),
                              0x008A0DBC: (1228, 4), 0x008A0DC0: (1136, 8),
                              0x008A0DF1: (1266, 1), 0x008A0970: (8, 8),
                              0x008A0930: (32, 16), 0x008A009C: (16 if grouped else 1128, 4),
                              0x008A0928: (24 if grouped else 16, 8)})
                for i, (offset, width) in enumerate([
                        (0, 8), (1128 if grouped else 24, 8), (48, 8), (56, 32), (1120, 8),
                        (1144, 16), (1160, 8), (1168, 4), (1176, 4), (1200, 8),
                        (1208, 4), (1212, 4), (1216, 4), (1220, 4)]):
                    slots[0x900000 + i * 32] = offset, width
                names = {address: "_v%X" % address for address in slots}
                rows = [(a, width, names[a]) for a, (_, width) in slots.items()]
                positions = {names[a]: offset for a, (offset, _) in slots.items()}
                writer = ObjectWriter()
                writer.sections.extend((
                    (".bss", 0xC0400080, bytes(1267), list(positions), False),
                    (".text", 0x60500020, bytes(4), ["_use"], False, [(0, names[0x008A0DD0], REL_DIR32)]),
                ))
                raw = bytearray(writer.build())
                table, = struct.unpack_from("<I", raw, 8)
                struct.pack_into("<I", raw, 40, 0)
                for index, name, *_ in read_symbols(raw):
                    if name in positions:
                        struct.pack_into("<IhH", raw, table + 18 * index + 8, positions[name], 1, 0)
                raw = bytes(raw)
                result = order_surface_colors(raw, rows)
                before, after = CoffObject(raw), CoffObject(result)
                self.assertEqual(before.sections, after.sections)
                values = {s.name: s.value for s in after.symbols}
                for a in slots:
                    if 0x008A0DC8 <= a < 0x008A0DF0:
                        expected = 8 + a - 0x008A0DC8 if grouped else 1224 + (a - 0x008A0DE8) % 40
                        self.assertEqual(values[names[a]], expected)
                self.assertEqual(values[names[0x008A0DBC]], 1196)
                self.assertEqual(order_surface_colors(result, rows), result)
                self.assertEqual(order_surface_colors(raw, rows[:-1]), raw)
                self.assertEqual(order_surface_colors(raw, [(0x008A0DC8, 3, rows[0][2])] + rows[1:]), raw)

    def test_verified_extent_can_exclude_the_separate_empty_string(self):
        original = fixture(extra_comdat="??_C@_00A@?$AA@")
        extent = (0x900000, 0x900008, 8)
        self.assertEqual(reorder(original, BINDINGS), original)
        self.assertEqual(reorder(original, BINDINGS, (0x900000, 0x90000C, 8)), original)
        updated = reorder(original, BINDINGS, extent)
        self.assertNotEqual(updated, original)
        self.assertEqual(CoffObject(updated).sections[2], CoffObject(original).sections[2])
        self.assertEqual(CoffObject(updated).symbols[-1], CoffObject(original).symbols[-1])
        other = fixture(extra_comdat="_unrelated_bss")
        self.assertEqual(reorder(other, BINDINGS, extent), other)

    def test_house_window_preserves_external_slots_and_extent(self):
        from native_bss import order_house_window

        rows = [(0x0089C374, 4, "?DAT_0089C374@@3PAVHouseClass@@A", "house.obj"),
                (0x00A8F040, 4, "?DAT_00A8F040@@3HA", "house.obj")]
        cursor = 0x00A8EF58
        widths = (8, 8, 16, 32, 4, 8, 32, 24, 8, 4, 8, 12, 4, 8, 8, 8, 12, 4, 8, 4, 4)
        names = {0: "_RAD_90", 19: "_LEVEL_LEPTON_H"}
        for i, width in enumerate(widths):
            if width % 8 == 0:
                cursor = (cursor + 7) & ~7
            rows.append((cursor, width, names.get(i, f"_item{i}"), "house.obj"))
            cursor += width
        self.assertEqual(cursor, 0x00A8F040)
        layout = {name: va - 0x00A8EF58 + 16 for va, _, name, _ in rows[2:]}
        layout.update({rows[0][2]: 0, rows[1][2]: 8})
        writer = ObjectWriter()
        writer.sections.append((".bss", 0xC0400080, bytes(248), list(layout), False))
        raw = bytearray(writer.build())
        table, = struct.unpack_from("<I", raw, 8)
        struct.pack_into("<I", raw, 40, 0)
        for index, name, *_ in read_symbols(raw):
            if name in layout:
                offset = {16: 24, 24: 16}.get(layout[name], layout[name])
                struct.pack_into("<IhH", raw, table + 18 * index + 8, offset, 1, 0)
        raw = bytes(raw)
        fixed = order_house_window(raw, rows)
        self.assertEqual({s.name: s.value for s in CoffObject(fixed).symbols if s.name in layout}, layout)
        self.assertEqual(CoffObject(raw).sections, CoffObject(fixed).sections)
        self.assertEqual(order_house_window(raw, rows[1:]), raw)
        self.assertEqual(order_house_window(raw, rows + [(0x00A8EF60, 4, "_other", "other.obj")]), raw)

    def test_requires_full_non_overlapping_layout_with_same_extent(self):
        original = fixture()
        for bindings in ({"_first": BINDINGS["_first"]},
                         {**BINDINGS, "_first": (0x900008, 4)},
                         {**BINDINGS, "_first": (0x900000, 4)},
                         {**BINDINGS, "_second": (0x900001, 3)}):
            with self.subTest(bindings=bindings):
                self.assertEqual(reorder(original, bindings), original)

    def test_resizes_only_when_sizes_addresses_and_padding_are_verified(self):
        raw = bytearray(fixture(first_size=8))
        struct.pack_into("<I", raw, 20 + 36, 0xC0400080)  # eight-byte section alignment
        original = bytes(raw)
        bindings = {"_first": (0x900008, 8), "_second": (0x900000, 4)}
        proof = (0x900000, 0x900010, 12)
        self.assertEqual(reorder(original, bindings), original)
        self.assertEqual(reorder(original, bindings, (*proof[:2], 8)), original)
        self.assertEqual(reorder(original, bindings, (0x900000, 0x900018, 12)), original)
        self.assertEqual(reorder(original, {**bindings, "_first": (0x900006, 10)}, proof), original)
        # Both the section header and its auxiliary symbol record describe the new extent.
        reordered = reorder(original, bindings, proof)
        table, = struct.unpack_from("<I", reordered, 8)
        self.assertEqual(struct.unpack_from("<I", reordered, table + 18), (16,))
        old, new = CoffObject(original), CoffObject(reordered)
        self.assertEqual(new.sections[0].data, bytes(16))
        self.assertEqual(new.sections[1:], old.sections[1:])
        self.assertEqual({s.name: s.value for s in new.symbols if s.name in bindings},
                         {"_first": 8, "_second": 0})

    def test_worlddom_preserves_writepcx_boundary_with_shared_pointer_owners(self):
        from native_bss import worlddom_bindings

        sizes = (4, 8, 4, 4, 4, 16, 4, 8, 4, 8, 8, 4, 4, 12, 4, 4, 8, 4, 8, 8,
                 12, 4, 8, 4, 8, 8, 8, 4, 8, 4, 4, 4)
        first = "?g_WDTUnusedPointer1@@3V?$WDTPointer@D@@A"
        second = "?g_WDTUnusedPointer2@@3V?$WDTPointer@D@@A"
        bindings = {}
        cursor = 0x00B77EB0
        for i, size in enumerate(sizes):
            alignment = min(8, size & -size)
            cursor = (cursor + alignment - 1) & -alignment
            name = {21: first, 23: second}.get(i, str(i))
            bindings[name] = cursor, size
            cursor += size

        targets, extent = worlddom_bindings(bindings)
        self.assertEqual(extent, (0, 228, 220))
        self.assertEqual(targets["24"], (152, 8))
        self.assertEqual(targets["8"], (176, 4))
        self.assertEqual(targets["28"], (64, 8))
        self.assertEqual(targets[first], (192, 4))
        self.assertEqual(targets[second], (208, 4))
        self.assertEqual(targets["31"], (224, 4))
        self.assertEqual(sorted(targets), sorted(bindings))
        for bad in (dict(bindings, extra=(0x00B77F64, 4)),
                    {**bindings, first: (0x00B77F60, 4)},
                    {**bindings, "25": (0x00B77F70, 4)}):
            self.assertEqual(worlddom_bindings(bad), (bad, None))

    def test_keeps_a_verified_unnamed_span_without_inventing_symbols(self):
        original = fixture()
        bindings = {**BINDINGS, "_first": (0x901004, 4)}
        extent = (0x900000, 0x901008, 8)
        reserved = ((0x900004, 0x901004),)
        self.assertEqual(reorder(original, bindings, extent), original)
        self.assertEqual(reorder(original, bindings, reserved=reserved), original)
        self.assertEqual(reorder(original, bindings, extent, ((0x900000, 0x901004),)), original)
        updated = CoffObject(reorder(original, bindings, extent, reserved))
        old = CoffObject(original)
        self.assertEqual(updated.sections[0].data, bytes(4104))
        self.assertEqual(updated.sections[1:], old.sections[1:])
        self.assertEqual([sym.name for sym in updated.symbols], [sym.name for sym in old.symbols])
        self.assertEqual({s.name: s.value for s in updated.symbols if s.name in bindings},
                         {"_first": 4100, "_second": 0})
        padded = bytearray(original)
        struct.pack_into("<I", padded, 20 + 36, 0xC0400080)
        padded_end = (0x900000, 0x901008, 8)
        padded_bindings = {**bindings, "_first": (0x901000, 4)}
        padded_span = ((0x900004, 0x901000),)
        section = CoffObject(reorder(bytes(padded), padded_bindings, padded_end, padded_span)).sections[0]
        self.assertEqual(len(section.data), 4104)

    def test_file_backed_bss_requires_zero_bytes_and_a_qualified_owner(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("data", "wpaudio", "vqalib"):
                (root / name).mkdir()
            (root / "data/native_bss_extents.csv").touch()
            (root / "data/native_bss_unnamed.csv").write_text(
                "object,retail_begin,retail_end,compiled_size,unnamed_spans\n"
                "wpaudio/audio.obj,0x900000,0x900010,8,0x900004:0x90000C\n",
                encoding="ascii")
            work = [root / name / "audio.obj" for name in ("wpaudio", "vqalib")]
            for path in work:
                path.write_bytes(fixture())
            retail_path, totals = root / "game.exe", root / "totals.json"
            retail_path.touch()
            totals.touch()
            files = SimpleNamespace(ROOT=root, RETAIL=retail_path, TOTALS=totals)
            symbols = [(".data", 0x900000, 4, "_second", "bss", "audio.obj"),
                       (".data", 0x90000C, 4, "_first", "bss", "audio.obj")]
            image = SimpleNamespace(by_name={".data": (0x8FFF00, 0x1000, 0, 0x108)},
                                    fill=lambda _, size: bytes(size))
            with patch("native_bss.paths", files), patch("native_bss.Retail", return_value=image):
                staged = stage(work, root, root / "stage", {"symbols": symbols})
                self.assertNotEqual(staged[0], work[0])
                self.assertEqual(staged[1], work[1])
                self.assertEqual(len(CoffObject(staged[0].read_bytes()).sections[0].data), 16)
                conflicting = symbols + [(".data", 0x900004, 1, "value", "global", "another.obj")]
                self.assertEqual(stage(work, root, root / "stage", {"symbols": conflicting}), work)
                image.fill = lambda _, size: b"\x01" * size
                self.assertEqual(stage(work, root, root / "stage", {"symbols": symbols}), work)

    def test_verified_extent_can_end_before_the_next_section_alignment(self):
        raw = bytearray(fixture(first_size=12))
        struct.pack_into("<I", raw, 20 + 36, 0xC0400080)
        original = bytes(raw)
        bindings = {"_first": (0x900008, 12), "_second": (0x900000, 4)}
        self.assertEqual(reorder(original, bindings), original)
        self.assertEqual(reorder(original, bindings, (0x900000, 0x900017, 16)), original)

        reordered = CoffObject(reorder(original, bindings, (0x900000, 0x900014, 16)))
        self.assertEqual(len(reordered.sections[0].data), 20)
        self.assertEqual({s.name: s.value for s in reordered.symbols if s.name in bindings},
                         {"_first": 8, "_second": 0})

    def test_only_confirmed_commons_outside_the_extent_are_ignored(self):
        writer = ObjectWriter()
        writer.add_common("_common", 4)
        raw = writer.build()
        extent = (0x900000, 0x900008, 8)
        inside = [(0x900000, 4, "_first"), (0x900004, 4, "_second")]
        matched = [*inside, (0x901000, 4, "_common")]
        self.assertEqual(block_entries(raw, matched, None), matched)
        self.assertEqual(block_entries(raw, matched, extent), inside)
        for outlier in ((0x901000, 8, "_common"), (0x900006, 4, "_common"), (0x901000, 4, "_missing")):
            with self.subTest(outlier=outlier):
                self.assertEqual(block_entries(raw, [*inside, outlier], extent), [])

    def test_orders_a_standalone_definition_at_the_next_aligned_block(self):
        with TemporaryDirectory() as directory:
            stand = Path(directory) / "single.obj"
            neighbour = Path(directory) / "next.obj"
            writer = ObjectWriter()
            writer.sections.append((".bss", 0xC0300080, bytes(1), ["_flag"], False))
            raw = bytearray(writer.build())
            struct.pack_into("<I", raw, 40, 0)
            stand.write_bytes(raw)
            raw = bytearray(fixture())
            struct.pack_into("<I", raw, 20 + 36, 0xC0400080)
            neighbour.write_bytes(raw)

            rows = [(0x900000, 1, "_flag", stand.name), (0x900008, 4, "_first", neighbour.name)]
            self.assertEqual(order_data_only([neighbour, stand], rows), [stand, neighbour])
            for misplaced in (
                (0x900010, 4, "_first", neighbour.name),  # a hole larger than alignment
                (0x900008, 4, "_second", neighbour.name),  # inside the next block
                (0x900000, 4, "_first", neighbour.name),  # overlapping ownership
            ):
                with self.subTest(misplaced=misplaced):
                    self.assertEqual(order_data_only([neighbour, stand], [rows[0], misplaced]),
                                     [neighbour, stand])

    def test_orders_depth_storage_only_when_both_sections_agree(self):
        from native_bss import order_depth_storage
        with TemporaryDirectory() as directory:
            out = Path(directory)
            depth = out / "_zbuffer.obj"
            abstract = out / "abstract.obj"
            pointer = "?DepthBuffer@@3PAVZBuffer@@A"
            gradients = "?ZGradients@@3PAUZGradStruct@@A"
            writer = ObjectWriter()
            writer.sections.extend((
                (".data", 0xC0300040, bytes(range(96)), [gradients], False),
                (".bss", 0xC0300080, bytes(4), [pointer], False),
            ))
            depth.write_bytes(writer.build())
            rows = [(".data", 0x817710, 96, gradients, "global", depth.name),
                    (".data", 0x817770, 28, "??_R0?AUIRTTITypeInfo@@@8", "rtti", abstract.name),
                    (".bss", 0x887644, 4, pointer, "bss", depth.name)]
            names = ("_RECT_NONE", "_RAD_90", "_RECT_NONE_2", "_CELL_NONE", "_CELL_LEPTON_DIAG",
                     "_RAD_60", "_CELL_SLOPE_ANGLE", "_COORD_NONE", "_CELL_DIAG_SLOPE_ANGLE",
                     "_RAD_45", "_PIXELS_PER_LEPTON", "_CELL_CENTER_COORD", "_BRIDGE_LEPTON_HEIGHT",
                     "_LEPTONS_PER_PIXEL", "_LEVEL_LEPTON_H")
            before = dict(zip(names, (32, 0, 112, 48, 88, 8, 128, 72, 16, 24, 56, 96, 136, 64, 140)))
            expected = dict(zip(names, (24, 0, 104, 76, 80, 88, 96, 120, 8, 16, 40, 48, 60, 64, 72)))
            va = 0x887630
            for name, width in zip(names, (16, 8, 16, 8, 8, 8, 8, 16, 8, 8, 8, 12, 4, 8, 4)):
                if name == "_RAD_90":
                    va = 0x887648
                rows.append((".bss", va, width, name, "bss", abstract.name))
                va += width
            writer = ObjectWriter()
            writer.sections.append((".bss", 0xC0400080, bytes(144), names, False))
            raw = bytearray(writer.build())
            table, = struct.unpack_from("<I", raw, 8)
            struct.pack_into("<I", raw, 40, 0)
            for i, name, *_ in read_symbols(raw):
                if name in before:
                    struct.pack_into("<I", raw, table + 18 * i + 8, before[name])
                    struct.pack_into("<H", raw, table + 18 * i + 14, 0)
            abstract.write_bytes(raw)
            retail = SimpleNamespace(fill=lambda va, size: bytes(range(size)))
            objects = [abstract, depth]
            result = order_depth_storage(objects, out, {"symbols": rows}, retail)
            self.assertEqual(result[0], depth)
            obj = CoffObject(result[1].read_bytes())
            self.assertEqual(len(obj.sections[0].data), 132)
            self.assertEqual({s.name: s.value for s in obj.symbols if s.name in before}, expected)
            self.assertEqual(abstract.read_bytes(), raw)
            for i in range(len(rows)):
                placement = {"symbols": rows[:i] + rows[i+1:]}
                self.assertEqual(order_depth_storage(objects, out, placement, retail), objects)
            retail.fill = lambda va, size: bytes(size)
            self.assertEqual(order_depth_storage(objects, out, {"symbols": rows}, retail), objects)

    def test_orders_surface_after_the_verified_script_boundary(self):
        with TemporaryDirectory() as directory:
            surface = Path(directory) / "_surface.obj"
            script = Path(directory) / "_script.obj"
            source = Path(directory) / "_source.obj"
            names = [f"_surface_{index}" for index in range(10)] + ["?TacticalMap@@3PAVTactical@@A"]
            flag = "?HicolorFlag@@3_NA"
            writer = ObjectWriter()
            writer.sections.extend((
                (".bss", 0xC0300080, bytes(44), names, False),
                (".data", 0xC0100040, b"\1", [flag], False),
            ))
            raw = bytearray(writer.build())
            table, = struct.unpack_from("<I", raw, 8)
            for index, name, *_ in read_symbols(raw):
                if name in names:
                    struct.pack_into("<I", raw, table + 18 * index + 8, names.index(name) * 4)
            surface.write_bytes(raw)

            writer = ObjectWriter()
            writer.sections.append((".bss", 0xC0400080, bytes(132), ["_LEVEL_LEPTON_H"], False))
            raw = bytearray(writer.build())
            table, = struct.unpack_from("<I", raw, 8)
            index, = [index for index, name, *_ in read_symbols(raw) if name == "_LEVEL_LEPTON_H"]
            struct.pack_into("<I", raw, table + 18 * index + 8, 128)
            script.write_bytes(raw)

            writer = ObjectWriter()
            writer.sections.append((".data", 0xC0300040, b"Air\0", ["_direction"], False))
            source.write_bytes(writer.build())

            rows = [(0x8872FC + i * 4, 4, name, surface.name) for i, name in enumerate(names)]
            rows.append((0x8872F8, 4, "_LEVEL_LEPTON_H", script.name))
            objects = [surface, script, source]
            initialized = [(0x8175B0, 1, flag, surface.name)]
            retail = type("Retail", (), {"fill": lambda self, start, size: b"\1"})()
            self.assertEqual(order_surface_storage(objects, rows, initialized, retail), [script, source, surface])
            self.assertEqual(order_surface_storage(objects, rows[1:], initialized, retail), objects)
            self.assertEqual(order_surface_storage(objects, rows, [], retail), objects)

    def test_globals_window_uses_the_native_anchor_and_preserves_session(self):
        # Collapse unrelated CD runs into ranges. The prefix contains RAD_90,
        # BlackColor, AnimTypes, Houses. WhiteColor occupies a later slot.
        start, end = 0xA83CB8, 0xA8EDA4
        scen, session = 0xA8B230, 0xA8B238
        black, white = 0xA83CD9, 0xA80220
        sizes = {0x8B4168: 8, black: 3, 0x8B4150: 24, 0xA80228: 24, white: 8,
                 start: 24, start + 24: 4, black + 3: scen - black - 3,
                 scen: 8, session: 12508, 0xA8E314: end - 4 - 0xA8E314, end - 4: 4,
                 0xA8EDD8: 4, 0xA8EDDC: 4, 0x887734: 4, 0x889F64: 1}
        origin = 64
        offsets = {a: origin + a - start for a in sizes}
        offsets.update({0x8B4168: 0, black: 8, 0x8B4150: 16, 0xA80228: 40,
                        white: origin + 24, start + 24: origin + 32})
        limit = origin + end - start
        offsets.update({0xA8EDD8: limit, 0xA8EDDC: limit + 4,
                        0x887734: limit + 8, 0x889F64: limit + 12})
        result = globals_window(offsets, sizes, limit + 14)
        self.assertEqual(result[start], origin)
        self.assertEqual(result[scen], offsets[scen])
        self.assertEqual(result[session], offsets[session])
        self.assertEqual(result[black], origin + black - start)
        self.assertEqual(result[white], offsets[0xA80228] - 8)
        self.assertEqual(result[0x8B4168], result[0x8B4150] + 24)
        self.assertIsNone(globals_window(offsets, sizes, limit + 12))
        self.assertIsNone(globals_window(offsets | {session: offsets[session] + 8},
                                         sizes, limit + 14))
        self.assertIsNone(globals_window(offsets, sizes | {start + 24: 10}, limit + 14))

    def test_globals_outlist_preserves_the_superweapons_anchor(self):
        color, flag = 0x8B40E0, 0x8B41C0
        queue, anchor = 0xA802C8, 0xA83CB8
        sizes = {color: 8, flag: 8, queue: 14736, 0xA83C58: 16, 0xA83C68: 24,
                 0xA83C80: 24, 0xA83C98: 24, anchor: 24}
        symbols = {color: SimpleNamespace(name="?DAT_008B40E0@@3VRGBClass@@A"),
                   flag: SimpleNamespace(name="?PlayerRestarts@@3_NA")}
        offsets = {}
        size = 0
        for va, width in sizes.items():
            offsets[va] = size
            size += width
        result = globals_outlist(offsets, sizes, symbols, size)
        self.assertEqual(result[anchor], offsets[anchor])
        self.assertEqual(result[anchor] - result[queue], anchor - queue)
        self.assertEqual(result[color], result[flag] + 1)
        self.assertEqual(globals_outlist(offsets, sizes | {color: 4}, symbols, size), offsets)
        changed = offsets | {queue: offsets[queue] + 4}
        self.assertEqual(globals_outlist(changed, sizes, symbols, size), changed)
        symbols[flag].name = "?PlayerRestarts@@3HA"
        self.assertEqual(globals_outlist(offsets, sizes, symbols, size), offsets)

    def test_leaves_sections_referenced_through_the_section_symbol_untouched(self):
        raw = bytearray(fixture())
        reloc, = struct.unpack_from("<I", raw, 20 + 40 + 24)
        struct.pack_into("<I", raw, reloc + 4, 0)  # the .bss section symbol
        self.assertEqual(reorder(bytes(raw), BINDINGS), bytes(raw))


class PairedExtentsTests(unittest.TestCase):
    def test_only_accepts_both_extents_together(self):
        from native_bss import paired_extents

        directory = Path("out/retail-bss")
        tab, tactical, other = Path("tab.obj"), Path("tactical.obj"), Path("other.obj")
        changed = [directory / "src" / tab, directory / tactical, directory / other]
        original = [tab, tactical, other]
        self.assertEqual(paired_extents(original, changed.copy(), directory), changed)
        for first, second in [(tab, changed[1]), (changed[0], tactical), (tab, tactical)]:
            self.assertEqual(paired_extents(original, [first, second, changed[2]], directory),
                             [tab, tactical, changed[2]])
        self.assertEqual(paired_extents([tab], changed[:1], directory), [tab])
        self.assertEqual(paired_extents(original + [tab], changed + [tab], directory),
                         [tab, tactical, changed[2], tab])
        grouped = Path("out/retail-bss-groups/tab.obj")
        self.assertEqual(paired_extents(original, [grouped, *changed[1:]], directory),
                         [grouped, tactical, changed[2]])


if __name__ == "__main__":
    unittest.main()
