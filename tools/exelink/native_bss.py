# SPDX-License-Identifier: MIT
"""Restore the retail offsets within completely verified native BSS blocks."""

from collections import Counter, defaultdict
import csv
import struct

import native_bss_groups

from coff import CoffObject, STORAGE_EXTERNAL
from coffgen import (CLASS_STATIC, COMDAT_ANY, I386, SCN_LNK_COMDAT, SCN_LNK_NRELOC_OVFL,
                     read_symbols, section_alignment)
from data_layout import normal_name
from hybrid import Retail
import native_wol_bss
import paths

UNINITIALIZED_DATA = 0x80
EMPTY_STRING = "??_C@_00A@?$AA@"

# These four definitions occupy a closed window before ParticleSystemTypes.
# The offsets describe VC6's original object, before the retail permutation.
PLAYER_STORAGE = {
    "?PlayerAborts@@3_NA": (0x00A83D48, 1, 24),
    "?PlayerWins@@3_NA": (0x00A83D49, 3, 25),
    "?PlayerPtr@@3PAVHouseClass@@A": (0x00A83D4C, 4, 28),
    "?ShowTimers@@3V?$DynamicVectorClass@PAVSuperClass@@@@A": (0x00A83D50, 24, 0),
}
PLAYER_WINDOW = (0x00A83D48, 0x00A83D68)
PLAYER_NEXT = "?ParticleSystemTypes@@3V?$DynamicVectorClass@PAVParticleSystemTypeClass@@@@A"


def dense(ranges, size, alignment, exact_padding=False):
    """Require a complete block, with room only for ordinary alignment between variables."""
    cursor = 0
    for start, width in sorted(ranges):
        if width <= 0 or not 0 <= start - cursor < alignment:
            return False
        if exact_padding and not alignment_gap(cursor, start, alignment):
            return False
        cursor = start + width
    return (0 <= size - cursor < alignment
            and (not exact_padding or alignment_gap(cursor, size, alignment)))


def order_house_window(raw, rows):
    """Recover the House run from RAD_90 through the AI guard in a fixed-size block."""
    start, end = 0x00A8EF58, 0x00A8F040
    entries = [(va, size, name) for va, size, name, owner in rows if owner == "house.obj"]
    if (len(entries) != 23 or any(owner != "house.obj" and va < end and va + size > start
                                 for va, size, _, owner in rows)):
        return raw
    # DAT_0089C374 belongs much earlier in the CD. DAT_00A8F040 follows
    # the guard but lies past the compiled end when the two offset tables
    # and BuildChoice retain their existing spacing. Keep the two separate
    # globals in the leading slots, outside the contiguous retail run.
    prefix = {0x0089C374: ("?DAT_0089C374@@3PAVHouseClass@@A", 0),
              0x00A8F040: ("?DAT_00A8F040@@3HA", 8)}
    bindings = {}
    for va, width, name in entries:
        if va in prefix:
            expected, offset = prefix[va]
            if name != expected or width != 4:
                return raw
        elif start <= va < va + width <= end:
            offset = va - start + 16
        else:
            return raw
        if width <= 0 or offset % min(width & -width, 8):
            return raw
        bindings[name] = (offset, width)
    if (len(bindings) != len(entries) or bindings.get("_RAD_90") != (16, 8)
            or bindings.get("_LEVEL_LEPTON_H") != (240, 4)):
        return raw
    return reorder(raw, bindings, (0, 248, 248))


def alignment_gap(cursor, offset, maximum):
    # The largest allowed alignment that divides offset supplies the widest possible gap.
    alignment = min(maximum, (offset & -offset) or maximum)
    return (cursor + alignment - 1) & -alignment == offset


def worlddom_bindings(bindings):
    """Keep the campaign run in the existing WorldDom footprint before WritePCX."""
    begin = 0x00B77EB0
    slots = sorted((address, size, name) for name, (address, size) in bindings.items())
    if (len(slots) != 32 or slots[0][0] != begin or slots[20][:2] != (0x00B77F48, 12)
            or slots[8][:2] != (0x00B77EF0, 4) or slots[28][:2] != (0x00B77F88, 8)
            or slots[-1][:2] != (0x00B77F98, 4)
            or bindings.get("?g_WDTUnusedPointer1@@3V?$WDTPointer@D@@A") != (0x00B77F54, 4)
            or bindings.get("?g_WDTUnusedPointer2@@3V?$WDTPointer@D@@A") != (0x00B77F60, 4)
            or [s[:2] for s in slots[24:27]] != [(0x00B77F68, 8), (0x00B77F70, 8), (0x00B77F78, 8)]
            or not dense([(a - begin, w) for a, w, _ in slots], 236, 8, exact_padding=True)):
        return bindings, None
    # Sharing the accessor and destructor storage removes two four-byte variables.
    # The full CD order would move WritePCX eight bytes later. Retain the first
    # campaign at +152 and keep the three contiguous rc_ptrs together there.
    # Retain WDT_Faction_Name's fallback at +176, after the campaign run.
    # LEPTONS_PER_PIXEL fills the fallback's former eight-byte aligned slot.
    prefix = slots[:8] + [slots[28]] + slots[9:20]
    owners = slots[24:27] + [slots[8]] + slots[20:24]
    targets = {}
    cursor = 0
    for _, width, name in prefix + owners + [slots[27]] + slots[29:]:
        alignment = min(8, width & -width)
        cursor = (cursor + alignment - 1) & -alignment
        targets[name] = cursor, width
        cursor += width
    if cursor != 228:
        return bindings, None
    return targets, (0, 228, 220)


def empty_string_comdat(raw, obj, section):
    """Identify VC6's ordinary folded one-byte zero string, outside the BSS block."""
    flags = SCN_LNK_COMDAT | UNINITIALIZED_DATA
    if (section.flags & flags != flags
            or section.data != b"\0" or section.relocs):
        return False
    header = 20 + 40 * (section.number - 1)
    if struct.unpack_from("<I", raw, header + 20)[0]:
        return False
    labels = [sym for sym in obj.symbols if sym.section == section.number and sym.name != ".bss"]
    if (len(labels) != 1
            or (labels[0].name, labels[0].value, labels[0].type, labels[0].storage)
            != (EMPTY_STRING, 0, 0, STORAGE_EXTERNAL)):
        return False
    table, = struct.unpack_from("<I", raw, 8)
    definitions = [i for i, name, value, sec, storage, aux in read_symbols(raw)
                   if name == ".bss" and value == 0 and sec == section.number
                   and storage == CLASS_STATIC and aux == 1]
    return len(definitions) == 1 and raw[table + 18 * (definitions[0] + 1) + 14] == COMDAT_ANY


def reorder(raw, bindings, extent=None, reserved=()):
    """Move verified BSS definitions, resizing only when all extent evidence agrees."""
    machine, _, _, _, _, optional = struct.unpack_from("<HHIIIH", raw)
    if machine != I386 or optional:
        return raw
    obj = CoffObject(raw)
    sections = [s for s in obj.sections if s.name == ".bss" and s.data
                and (not reserved or not s.flags & SCN_LNK_COMDAT)]
    separate_literal = False
    if len(sections) == 2 and extent is not None and not reserved:
        main = [s for s in sections if not empty_string_comdat(raw, obj, s)]
        separate_literal = len(main) != len(sections)
        sections = main
    if len(sections) != 1 or any(s.flags & SCN_LNK_NRELOC_OVFL for s in obj.sections):
        return raw
    section, = sections
    header = 20 + 40 * (section.number - 1)
    size, raw_ptr = struct.unpack_from("<II", raw, header + 16)
    if (not section.flags & UNINITIALIZED_DATA or section.flags & SCN_LNK_COMDAT
            or raw_ptr or section.relocs):
        return raw
    definitions = [s for s in obj.symbols if s.section == section.number and s.name != ".bss"]
    names = {normal_name(s.name): s for s in definitions}
    if (len(names) != len(definitions) or names.keys() != bindings.keys()
            or any(s.storage not in (CLASS_STATIC, STORAGE_EXTERNAL) or s.type != 0 for s in definitions)):
        return raw
    section_symbols = [i for i, name, value, sec, storage, aux in read_symbols(raw)
                       if sec == section.number and name == ".bss" and value == 0
                       and storage == CLASS_STATIC and aux == 1]
    if len(section_symbols) != 1:
        return raw
    section_symbol, = section_symbols
    if any(r.symbol == section_symbol for s in obj.sections for r in s.relocs):
        return raw

    origin = min(address for address, _ in bindings.values())
    alignment = section_alignment(raw, section.number)
    end = extent[1] if extent is not None and reserved else max(
        address + width for address, width in bindings.values())
    target_size = end - origin
    resizing = target_size != size
    needs_extent = resizing or reserved or separate_literal or end % alignment
    if origin % alignment or (needs_extent and extent != (origin, end, size)):
        return raw
    before = [(names[name].value, width) for name, (_, width) in bindings.items()]
    after = [(address - origin, width) for address, width in bindings.values()]
    # Audited unnamed spans occupy space in the retail block but supply no
    # symbol. Leave the compiled variable widths and all relocation indices intact.
    after.extend((start - origin, end - start) for start, end in reserved)
    if (not dense(before, size, alignment, exact_padding=resizing)
            or not dense(after, target_size, alignment, exact_padding=resizing)):
        return raw
    if before == after and not resizing:
        return raw

    table, = struct.unpack_from("<I", raw, 8)
    result = bytearray(raw)
    if resizing:
        auxiliary = table + 18 * (section_symbol + 1)
        if struct.unpack_from("<IHH", raw, auxiliary) != (size, 0, 0):
            return raw
        struct.pack_into("<I", result, header + 16, target_size)
        struct.pack_into("<I", result, auxiliary, target_size)
    for name, (address, _) in bindings.items():
        struct.pack_into("<I", result, table + 18 * names[name].index + 8, address - origin)
    return bytes(result)


def reorder_player_storage(raw, rows):
    """Restore the player state and timer list within their verified BSS window."""
    begin, end = PLAYER_WINDOW
    expected = {(address, size, name, "globals.obj") for name, (address, size, _) in PLAYER_STORAGE.items()}
    if ({row for row in rows if row[0] < end and begin < row[0] + row[1]} != expected
            or (end, 24, PLAYER_NEXT, "globals.obj") not in rows):
        return raw

    machine, _, _, table, _, optional = struct.unpack_from("<HHIIIH", raw)
    if machine != I386 or optional:
        return raw
    obj = CoffObject(raw)
    sections = [s for s in obj.sections if s.name == ".bss" and s.data and not s.flags & SCN_LNK_COMDAT]
    if len(sections) != 1 or any(s.flags & SCN_LNK_NRELOC_OVFL for s in obj.sections):
        return raw
    section, = sections
    raw_pointer, = struct.unpack_from("<I", raw, 20 + 40 * (section.number - 1) + 20)
    if raw_pointer or section.relocs or not section.flags & UNINITIALIZED_DATA:
        return raw
    symbols = list(read_symbols(raw))
    section_definitions = [i for i, name, offset, sec, storage, aux in symbols
                           if (name, offset, sec, storage, aux) == (".bss", 0, section.number, CLASS_STATIC, 1)]
    if len(section_definitions) != 1:
        return raw
    definition, = section_definitions
    if any(rel.symbol == definition for sec in obj.sections for rel in sec.relocs):
        return raw

    following = [s for s in obj.symbols if s.name == PLAYER_NEXT and s.section == section.number]
    if len(following) != 1:
        return raw
    boundary, = following
    start = boundary.value - (end - begin)
    alignment = section_alignment(raw, section.number)
    if start < 0 or start % alignment or begin % alignment or boundary.value + 24 > len(section.data):
        return raw
    window = [s for s in obj.symbols if s.section == section.number and s.name != ".bss"
              and (start <= s.value < boundary.value or s.name in PLAYER_STORAGE)]
    if (len(window) != len(PLAYER_STORAGE)
            or {(s.name, s.value - start) for s in window}
            != {(name, offset) for name, (_, _, offset) in PLAYER_STORAGE.items()}
            or any(s.storage != STORAGE_EXTERNAL or s.type for s in (*window, boundary))):
        return raw
    indices = {s.index for s in (*window, boundary)}
    if any(aux for i, _, _, _, _, aux in symbols if i in indices):
        return raw
    result = bytearray(raw)
    for symbol in window:
        address, _, _ = PLAYER_STORAGE[symbol.name]
        struct.pack_into("<I", result, table + 18 * symbol.index + 8, start + address - begin)
    return bytes(result)



def order_data_only(objects, rows):
    """Place a standalone BSS definition immediately before its verified neighbour."""
    by_owner = defaultdict(list)
    for row in rows:
        by_owner[row[3]].append(row)
    owners = defaultdict(list)
    for path in objects:
        owners[path.name].append(path)

    proposed = defaultdict(list)
    for path in objects:
        entries = by_owner[path.name]
        if len(entries) != 1 or len(owners[path.name]) != 1:
            continue
        start, size, name, _ = entries[0]
        raw = path.read_bytes()
        obj = CoffObject(raw)
        live = [sec for sec in obj.sections
                if sec.data and not sec.name.startswith((".debug$", ".drectve"))]
        if len(live) != 1:
            continue
        block, = live
        if (block.name != ".bss" or len(block.data) != size or block.relocs
                or not block.flags & UNINITIALIZED_DATA or block.flags & SCN_LNK_COMDAT
                or start % section_alignment(raw, block.number)):
            continue
        symbols = [sym for sym in obj.symbols if sym.section == block.number and sym.name != ".bss"]
        if (len(symbols) != 1 or normal_name(symbols[0].name) != name
                or symbols[0].value != 0 or symbols[0].storage != STORAGE_EXTERNAL):
            continue
        end = start + size
        others = [row for row in rows if row[3] != path.name]
        if any(va < end and va + width > start for va, width, _, _ in others):
            continue
        next_start = min((va for va, _, _, _ in others if va >= end), default=None)
        next_rows = [(symbol, owner) for va, _, symbol, owner in others if va == next_start]
        if len(next_rows) != 1:
            continue
        symbol, owner = next_rows[0]
        if len(owners[owner]) != 1:
            continue
        neighbour, = owners[owner]
        neighbour_raw = neighbour.read_bytes()
        target = CoffObject(neighbour_raw)
        bss = [sec for sec in target.sections if sec.name == ".bss" and sec.data
               and sec.flags & UNINITIALIZED_DATA and not sec.flags & SCN_LNK_COMDAT]
        if len(bss) != 1:
            continue
        section, = bss
        alignment = section_alignment(neighbour_raw, section.number)
        if (next_start == ((end + alignment - 1) & -alignment)
                and any(sym.section == section.number and sym.value == 0 and normal_name(sym.name) == symbol
                        for sym in target.symbols)):
            proposed[neighbour].append(path)

    moved = {neighbour: paths[0] for neighbour, paths in proposed.items() if len(paths) == 1}
    if moved.keys() & set(moved.values()):
        return objects  # Do not reorder ambiguous chains of standalone contributions.
    result = []
    moved_paths = set(moved.values())
    for path in objects:
        if path in moved:
            result.append(moved[path])
        if path not in moved_paths:
            result.append(path)
    return result

# In VC6's _rules.obj these two runs are densely packed in ordinary BSS.
# Each tuple gives the compiled order and the width of each verified slot.
RULES_WINDOWS = (
    (144, (("_LEPTONS_PER_PIXEL", 8), ("_COORD_NONE", 16), ("_CELL_LEPTON_DIAG", 8),
           ("?AIINI@@3VCCINIClass@@A", 88))),
    (440, (("?RA2MDINI@@3VCCINIClass@@A", 88), ("_CELL_CENTER_COORD", 12),
           ("?Rule@@3PAVRulesClass@@A", 4), ("_CELL_SLOPE_ANGLE", 8),
           ("_BRIDGE_LEPTON_HEIGHT", 4), ("_LEVEL_LEPTON_H", 4))),
)


def order_rules_windows(raw, bindings):
    """Apply retail order within two closed runs while retaining the compiled BSS extent."""
    obj = CoffObject(raw)
    sections = [sec for sec in obj.sections if sec.name == ".bss" and sec.data]
    if len(sections) != 1 or len(sections[0].data) != 560:
        return raw
    offsets = {normal_name(sym.name): sym.value for sym in obj.symbols
               if sym.section == sections[0].number and sym.name != ".bss"}
    if offsets.keys() != bindings.keys():
        return raw
    targets = {name: (offset, bindings[name][1]) for name, offset in offsets.items()}
    for start, members in RULES_WINDOWS:
        end = start
        for name, width in members:
            if offsets.get(name) != end or bindings[name][1] != width:
                return raw
            end += width
        cursor = start
        for name, width in sorted(members, key=lambda member: bindings[member[0]][0]):
            if cursor % min(width & -width, 8):
                return raw
            targets[name] = cursor, width
            cursor += width
    # reorder validates the complete symbol inventory, section relocations,
    # alignment and non-overlap before changing any COFF symbol value.
    return reorder(raw, targets)


def block_entries(raw, entries, extent):
    """Separate verified Commons outside an audited physical BSS block."""
    if extent is None:
        return entries
    begin, end, _ = extent
    inside = []
    outside = []
    for address, size, name in entries:
        if begin <= address < address + size <= end:
            inside.append((address, size, name))
        elif address + size <= begin or address >= end:
            outside.append((size, name))
        else:
            return []
    if not outside:
        return inside
    commons = Counter((normal_name(s.name), s.value) for s in CoffObject(raw).symbols
                      if s.section == 0 and s.storage == STORAGE_EXTERNAL and s.type == 0 and s.value > 0)
    if any(commons[name, size] != 1 for size, name in outside):
        return []
    return inside


def paired_extents(objects, staged, directory):
    """Tab grows by eight bytes and Tactical shrinks by eight at their shared boundary."""
    pair = {"tab.obj", "tactical.obj"}
    indices = [i for i, path in enumerate(objects) if path.name in pair]
    changed = [i for i in indices if staged[i] != objects[i] and staged[i].is_relative_to(directory)]
    if len(indices) == len(changed) == 2 and {objects[i].name for i in changed} == pair:
        return staged
    # An unrecognized input on either side must leave subsequent objects in place.
    for i in changed:
        staged[i] = objects[i]
    return staged


def order_surface_storage(objects, rows, initialized_rows, retail):
    """Place the data-only Surface contribution after the verified Script block."""
    surface = [path for path in objects if path.name == "_surface.obj"]
    script = [path for path in objects if path.name == "_script.obj"]
    source = [path for path in objects if path.name == "_source.obj"]
    if len(surface) != 1 or len(script) != 1 or len(source) != 1:
        return objects
    surface, = surface
    script, = script
    source, = source

    raw = surface.read_bytes()
    obj = CoffObject(raw)
    live = [sec for sec in obj.sections
            if sec.data and not sec.name.startswith((".debug$", ".drectve"))]
    if sorted(sec.name for sec in live) != [".bss", ".data"]:
        return objects
    bss, data = sorted(live, key=lambda sec: sec.name)
    if (not bss.flags & UNINITIALIZED_DATA or data.flags & UNINITIALIZED_DATA
            or any(sec.is_code or sec.relocs or sec.flags & SCN_LNK_COMDAT for sec in live)):
        return objects

    start, end = 0x008872FC, 0x00887328
    definitions = {(normal_name(sym.name), sym.value) for sym in obj.symbols
                   if sym.section == bss.number and sym.name != ".bss"}
    expected = {(name, va - start) for va, width, name, owner in rows
                if owner == surface.name and width == 4}
    if (len(bss.data) != end - start or start % section_alignment(raw, bss.number)
            or expected != definitions or {value for _, value in expected} != set(range(0, end - start, 4))
            or any(va < end and va + width > start and owner != surface.name
                   for va, width, _, owner in rows)):
        return objects

    flag = "?HicolorFlag@@3_NA"
    initialized = [(sym.name, sym.value) for sym in obj.symbols
                   if sym.section == data.number and sym.name != ".data"]
    if (initialized != [(flag, 0)] or (0x008175B0, len(data.data), flag, surface.name) not in initialized_rows
            or len(data.data) != 1 or data.data != retail.fill(0x008175B0, 1)):
        return objects

    previous = CoffObject(script.read_bytes())
    blocks = [sec for sec in previous.sections if sec.name == ".bss" and sec.data]
    if len(blocks) != 1:
        return objects
    block, = blocks
    tail = [(sym.value, sym.section) for sym in previous.symbols if sym.name == "_LEVEL_LEPTON_H"]
    if (len(block.data) != 132 or tail != [(128, block.number)]
            or (start - 4, 4, "_LEVEL_LEPTON_H", script.name) not in rows):
        return objects

    # The reinforcement names precede HicolorFlag in initialized storage.
    # Their object has no BSS between the Script and Surface contributions.
    if any(sec.data and (sec.is_code or sec.flags & UNINITIALIZED_DATA)
           for sec in CoffObject(source.read_bytes()).sections):
        return objects
    ordered = [path for path in objects if path != surface]
    after_script = ordered.index(script) + 1
    if after_script == len(ordered) or ordered[after_script] != source:
        return objects
    ordered.insert(after_script + 1, surface)
    return ordered


# Sort only the closed, measured subranges. Each row records the size of
# the object BSS, the compiled interval, count and both input CD labels.
PACKED_WINDOWS = {
    "conquer.obj": (168, 32, 120, 9, 0x0089E920, 0x0089E990),
    "infatype.obj": (136, 8, 132, 14, 0x00A8F248, 0x00A8F2BC),
    "ion.obj": (312, 68, 264, 24, 0x00A9F9CC, 0x00A9FAC8),
    "mapgen.obj": (3504, 16, 936, 11, 0x00ABDF90, 0x00ABE304),
    "mpcoop.obj": (160, 128, 156, 3, 0x00ABF480, 0x00ABF48C),
    "mpfreeforall.obj": (128, 96, 124, 3, 0x00ABF500, 0x00ABF50C),
    "mpobserver.obj": (128, 96, 124, 3, 0x00ABF938, 0x00ABF944),
    "mpsiege.obj": (128, 96, 124, 3, 0x00ABFA60, 0x00ABFA6C),
    "mpsiegeteam.obj": (128, 96, 124, 3, 0x00ABFAE0, 0x00ABFAEC),
    "mpunholyalliance.obj": (128, 96, 124, 3, 0x00ABFB68, 0x00ABFB74),
    "overlay.obj": (216, 0, 80, 7, 0x00AC1510, 0x00AC1548),
    "rules.obj": (136, 96, 136, 5, 0x00B053B8, 0x00B053B0),
    "startup.obj": (169, 0, 168, 19, 0x00B0BC50, 0x00B0BCE0),
    "uicmnds.obj": (264, 0, 244, 19, 0x00B0FD70, 0x00B0FE5C),
    "unit.obj": (304, 48, 256, 7, 0x00B1CFA8, 0x00B1D008),
    "winfix.obj": (332, 0, 292, 6, 0x00B730A4, 0x00B7309C),
}
GEOMETRY_WIDTHS = {
    "_CELL_NONE": 4, "_BRIDGE_LEPTON_HEIGHT": 4, "_LEVEL_LEPTON_H": 4,
    "_CELL_CENTER_COORD": 12, "_COORD_NONE": 12,
}


def order_window(raw, entries, window):
    """Keep the surrounding definitions and section size fixed."""
    size, start, stop, count, first, last = window
    obj = CoffObject(raw)
    sections = [s for s in obj.sections if s.name == ".bss" and s.data
                and not s.flags & SCN_LNK_COMDAT]
    if len(sections) != 1 or len(sections[0].data) != size:
        return raw
    section = sections[0]
    if section_alignment(raw, section.number) != 8:
        return raw
    records = {name: (a, w) for a, w, name in entries}
    if len(records) != len(entries):
        return raw
    slots = sorted((s.value, normal_name(s.name)) for s in obj.symbols
                   if s.section == section.number and s.name != ".bss")
    boundaries = {v for v, _ in slots} | {size}
    if len(boundaries) != len(slots) + 1 or not {start, stop} <= boundaries:
        return raw
    bindings = {}
    run = []
    for offset, name in slots:
        address, width = records.get(name, (0, 0))
        if not address or width < GEOMETRY_WIDTHS.get(name, 1):
            return raw
        width = GEOMETRY_WIDTHS.get(name, width)
        bindings[name] = offset, width
        if start <= offset < stop:
            run.append((address, name, width))
    if (len(run) != count or not run or (run[0][0], run[-1][0]) != (first, last)
            or len({a for a, _, _ in run}) != count):
        return raw
    cursor = start
    for address, name, width in sorted(run):
        # A Cell array can have a multiple-of-eight size and a four-byte
        # base. Use the observed alignment for these arrays.
        alignment = min(8 if address % 8 == 0 else 4, width & -width)
        cursor = (cursor + alignment - 1) & -alignment
        bindings[name] = cursor, width
        cursor += width
    if cursor > stop or stop - cursor >= 8:
        return raw
    result = reorder(raw, bindings, (0, size, size))
    return result if len(CoffObject(result).sections[section.number - 1].data) == size else raw


# Equal-width definitions left on opposite sides of the aligned groups.
# Each tuple identifies the compiled size, the two original slots by offset
# and CD address, and the fixed neighbour of the restored definition.
NEIGHBOR_PAIRS = {
    "bullettype.obj": (128, 0, 0x0089DEC8, 80, 0x0089DEC0, 0x0089DED0),
    "mouse.obj": (169, 88, 0x00ABF298, 104, 0x00ABF280, 0x00ABF2A0),
    "partsys.obj": (128, 8, 0x00AC4A48, 48, 0x00AC4A40, 0x00AC4A50),
    "phoneed.obj": (128, 8, 0x00AC4AD8, 48, 0x00AC4AD0, 0x00AC4AE0),
    "progress.obj": (264, 48, 0x00AC4F30, 0, 0x00AC4FE8, 0x00AC4F38),
    "radar.obj": (420, 200, 0x00B048F0, 48, 0x00B04970, 0x00B048E8),
    "rules.obj": (136, 80, 0x00B05390, 96, 0x00B05368, 0x00B05398),
    "uicmnds.obj": (264, 252, 0x00B0FE68, 240, 0x00B0FE70, 0x00B0FE6C),
    "unit.obj": (304, 0, 0x00B1D000, 96, 0x00B1CFF8, 0x00B1D008),
    "vanim.obj": (128, 8, 0x00B1D178, 48, 0x00B1D170, 0x00B1D180),
    "vanimtype.obj": (128, 8, 0x00B1D1F8, 48, 0x00B1D1F0, 0x00B1D200),
    "voc.obj": (192, 188, 0x00B1D3A0, 136, 0x00B1D3B0, 0x00B1D3A4),
    "winstub.obj": (1220, 120, 0x00B730D0, 0, 0x00B73310, 0x00B730D8),
    "wolpersonainformation.obj": (136, 56, 0x00B73598, 0, 0x00B735C8, 0x00B735A0),
}


def order_neighbors(raw, entries, pair):
    """Restore one CD adjacency without moving the intervening definitions."""
    size, source, move, target, peer, anchor = pair
    obj = CoffObject(raw)
    sections = [s for s in obj.sections if s.name == ".bss" and s.data
                and not s.flags & SCN_LNK_COMDAT]
    if (len(sections) != 1 or len(sections[0].data) != size
            or section_alignment(raw, sections[0].number) != 8):
        return raw
    slots = {normal_name(s.name): s.value for s in obj.symbols
             if s.section == sections[0].number and s.name != ".bss"}
    names = {va: name for va, _, name in entries}
    widths = {name: GEOMETRY_WIDTHS.get(name, width) for _, width, name in entries}
    if (len(names) != len(entries) or len(widths) != len(entries) or not slots.keys() <= widths.keys()
            or any(names.get(va) not in slots for va in (move, peer, anchor))):
        return raw
    width = abs(move - anchor)
    if (width not in (4, 8) or slots[names[anchor]] + move - anchor != target
            or (move > anchor and widths[names[anchor]] != width)):
        return raw
    offsets = sorted(slots.values())
    ends = dict(zip(offsets, offsets[1:] + [size]))
    for va, offset in ((move, source), (peer, target)):
        if (slots[names[va]] != offset or widths[names[va]] != width
                or ends[offset] != offset + width or offset % width):
            return raw
    slots[names[move]], slots[names[peer]] = target, source
    bindings = {name: (offset, widths[name]) for name, offset in slots.items()}
    return reorder(raw, bindings, (0, size, size))


def order_windows(objects, out, by_owner):
    counts = Counter(path.name for path in objects)
    result = []
    for path in objects:
        window = PACKED_WINDOWS.get(path.name)
        pair = NEIGHBOR_PAIRS.get(path.name)
        if (window or pair) and counts[path.name] == 1 and not path.is_relative_to(out / "retail-bss"):
            raw = path.read_bytes()
            ordered = order_window(raw, by_owner[path.name], window) if window else raw
            if pair:
                ordered = order_neighbors(ordered, by_owner[path.name], pair)
            if ordered != raw:
                path = out / "retail-bss-windows" / path.name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(ordered)
        result.append(path)
    return result


def stage(objects, objdir, out, placement):
    if not placement or not paths.RETAIL.is_file() or not paths.TOTALS.is_file():
        return objects
    extents = {}
    for filename in ("native_bss_extents.csv", "native_bss_unnamed.csv"):
        with (paths.ROOT / "data" / filename).open(newline="") as file:
            for row in csv.DictReader(file):
                range_text = row.get("unnamed_spans") or ""
                reserved = tuple(tuple(int(va, 16) for va in interval.split(":"))
                                 for interval in range_text.split("|") if interval)
                extent = (int(row["retail_begin"], 16), int(row["retail_end"], 16), int(row["compiled_size"]))
                extents[row["object"]] = extent, reserved
    rows = [(va, size, normal_name(name), owner) for _, va, size, name, kind, owner
            in placement["symbols"] if kind == "bss"]
    by_owner = defaultdict(list)
    for address, size, name, owner in rows:
        by_owner[owner].append((address, size, name))
    retail = Retail(paths.RETAIL)
    data_start, virtual_size, _, raw_size = retail.by_name[".data"]
    object_names = Counter(obj.name for obj in objects)
    qualified_names = Counter(obj.parent.name + "/" + obj.name for obj in objects)

    staged = []
    for path in objects:
        entries = by_owner[path.name]
        owner = path.parent.name + "/" + path.name
        specific = owner in extents and qualified_names[owner] == 1
        if len(entries) < 2 or (object_names[path.name] != 1 and not specific):
            staged.append(path)
            continue
        original = path.read_bytes()
        if path.name == "wonline.obj" and object_names[path.name] == 1:
            ordered = native_wol_bss.order(original, entries)
            if ordered != original:
                target = out / "retail-wol-bss" / path.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(ordered)
                path, original = target, ordered
        reordered = original
        extent, reserved = extents.get(owner if specific else path.name, (None, ()))
        if (path.name == "house.obj" and extent is None
                and data_start + raw_size <= 0x00A8EF58 < 0x00A8F040 <= data_start + virtual_size):
            ordered = order_house_window(original, rows)
            if ordered != original:
                target = out / "retail-bss" / path.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(ordered)
                staged.append(target)
                continue
        entries = block_entries(original, entries, extent)
        raw_end = data_start + raw_size
        if len(entries) >= 2:
            begin = min(address for address, _, _ in entries)
            end = extent[1] if reserved else max(address + size for address, size, _ in entries)
            bindings = {name: (address, size) for address, size, name in entries}
            if path.name == "worlddom.obj" and extent is None:
                bindings, extent = worlddom_bindings(bindings)
            overlap = any(va < end and va + size > begin and owner != path.name
                          for va, size, _, owner in rows)
            in_tail = False
            # The CD's file-backed alignment tail includes early zero-filled
            # globals. Require an audited extent and no initialized owner.
            if reserved and data_start <= begin < min(end, raw_end):
                tail_end = min(end, raw_end)
                in_tail = (not any(retail.fill(begin, tail_end - begin))
                           and not any(kind != "bss" and va < tail_end and va + width > begin
                                       for _, va, width, _, kind, _ in placement["symbols"]))
            if (len(bindings) == len(entries) and not overlap and (raw_end <= begin or in_tail)
                    and begin < end <= data_start + virtual_size):
                if reserved and any(start < va + width and va < end
                                    for start, end in reserved
                                    for _, va, width, _, _, _ in placement["symbols"]):
                    staged.append(path)
                    continue
                reordered = reorder(original, bindings, extent, reserved)
                if reordered == original and path.name == "_rules.obj" and extent is None:
                    reordered = order_rules_windows(original, bindings)
        if path.name == "globals.obj" and reordered == original:
            player_begin, player_end = PLAYER_WINDOW
            if raw_end <= player_begin < player_end <= data_start + virtual_size:
                reordered = reorder_player_storage(original, rows)
        if reordered != original:
            name = path.relative_to(objdir) if path.is_relative_to(objdir) else path.name
            target = out / "retail-bss" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(reordered)
            path = target
        staged.append(path)
    staged = native_bss_groups.stage(staged, out, by_owner)
    staged = order_windows(staged, out, by_owner)
    initialized = [(va, size, name, owner) for section, va, size, name, kind, owner in placement["symbols"]
                   if section == ".data" and kind == "global"]
    staged = paired_extents(objects, staged, out / "retail-bss")
    return order_surface_storage(order_data_only(staged, rows), rows, initialized, retail)

# CD-adjacent pairs. Move a whole aligned slot beside its neighbour.
# Entries give the left address, its width, and which member to move.
GLOBALS_NEIGHBORS = (
    (0x008B41E0, 24, "left"),  # building vector, DoList
    (0x00A83D98, 24, "right"),  # ParticleTypes, RAD_60
    (0x00A8E8C8, 8, "left"),   # TibSunFactory, TaskForces
    (0x00A8E958, 8, "left"),   # CELL_DIAG_SLOPE_ANGLE, Special
    (0x00A8EB20, 8, "left"),   # RAD_45, VoxelAnimTypes
    (0x00A8EB58, 8, "left"),   # PIXELS_PER_LEPTON, Options
    (0x00A8ECD8, 8, "left"),   # DropPodVoxel, VerNum
)


def globals_window(offsets, sizes, size):
    """Recover CD-relative offsets from SuperWeapons through SpecialDialog."""
    anchor, end = 0x00A83CB8, 0x00A8EDA4
    rad, anim = 0x008B4168, 0x008B4150
    white, houses, black = 0x00A80220, 0x00A80228, 0x00A83CD9
    # The two final flags form a separate pair across a 52-byte gap. The
    # narrow/wide zero strings have their own retail owners outside Globals.
    tail = (0x00A8EDD8, 0x00A8EDDC, 0x00887734, 0x00889F64)
    required = {rad: 8, anim: 24, white: 8, houses: 24, black: 3, anchor: 24,
                0x00A8B230: 8, 0x00A8B238: 12508, end - 4: 4,
                **dict(zip(tail, (4, 4, 4, 1)))}
    if offsets.keys() != sizes.keys() or any(sizes.get(va) != width for va, width in required.items()):
        return None
    origin = offsets[anchor]
    if (not offsets[rad] < offsets[black] < offsets[anim] < offsets[houses] < origin <= offsets[white]
            or any(offsets[va] != origin + va - anchor for va in (0x00A8B230, 0x00A8B238))):
        return None

    # Free BlackColor's eight-byte slot for WhiteColor before Houses and
    # move RAD_90 after AnimTypes. All other prefix definitions retain order.
    result = {}
    cursor = 0
    for va in sorted(offsets, key=offsets.get):
        if offsets[va] >= origin:
            break
        if va in (black, rad):
            continue
        if va == houses:
            result[white] = cursor
            cursor += sizes[white]
        result[va] = cursor
        cursor += sizes[va]
        if va == anim:
            result[rad] = cursor
            cursor += sizes[rad]
    if cursor != origin:
        return None

    # Keep the native start and section size. CD gaps in this run are at
    # most eight bytes. A missing definition must not open a larger hole.
    for va in sorted(sizes):
        if anchor <= va < end:
            result[va] = origin + va - anchor
    cursor = origin + end - anchor
    for va in tail:
        result[va] = cursor
        cursor += sizes[va]
    if (result.keys() != offsets.keys() or not dense([(x, sizes[a]) for a, x in result.items()], size, 9)
            or any(x % min(sizes[a] & -sizes[a], 8) for a, x in result.items())):
        return None
    return result


def globals_outlist(offsets, sizes, symbols, size):
    """Extend the verified Globals window back to the outgoing event queue."""
    color, flag = 0x008B40E0, 0x008B41C0
    queue, anchor = 0x00A802C8, 0x00A83CB8
    required = {color: 8, flag: 8, queue: 14736, 0x00A83C58: 16,
                0x00A83C68: 24, 0x00A83C80: 24, 0x00A83C98: 24, anchor: 24}
    if (any(sizes.get(va) != width for va, width in required.items())
            or symbols[color].name != "?DAT_008B40E0@@3VRGBClass@@A"
            or symbols[flag].name != "?PlayerRestarts@@3_NA"):
        return offsets
    # HouseTypes ends eight bytes before SuperWeapons in the CD. The
    # preceding queue, rectangle and three vectors are contiguous in both.
    start, stop = offsets[color], offsets[anchor]
    if (not start + 8 <= offsets[flag] < offsets[queue] < stop
            or any(offsets[va] != stop + va - anchor + 8
                   for va in required if queue <= va < anchor)):
        return offsets
    # The two eight-byte placement spans include alignment. RGBClass is
    # three bytes and PlayerRestarts is a bool. Use the available space
    # after the flag in the native link only, keeping separate names.
    result = {va: pos - 8 if start < pos < stop else pos for va, pos in offsets.items()}
    result[color] = result[flag] + 1
    widths = sizes | {color: 3, flag: 1}
    if (not dense([(pos, widths[va]) for va, pos in result.items()], size, 9)
            or any(pos % min(widths[va] & -widths[va], 8) for va, pos in result.items())):
        return offsets
    return result


def globals_neighbors(raw, entries):
    machine, = struct.unpack_from("<H", raw)
    if machine != I386:
        return raw
    obj = CoffObject(raw)
    sections = [s for s in obj.sections if s.name == ".bss" and s.data and not s.flags & SCN_LNK_COMDAT]
    if len(sections) != 1:
        return raw
    section, = sections
    if not section.flags & UNINITIALIZED_DATA or section.relocs:
        return raw
    records = [s for s in obj.symbols if s.section == section.number]
    section_defs = [s for s in records if s.name == ".bss"]
    if len(section_defs) != 1 or any(r.symbol == section_defs[0].index for s in obj.sections for r in s.relocs):
        return raw
    symbols = sorted((s for s in records if s.name != ".bss"), key=lambda s: s.value)
    bindings = {normal_name(name): (va, width) for va, width, name in entries}
    if (len(bindings) != len(entries) or not symbols or symbols[0].value
            or any(normal_name(s.name) not in bindings for s in symbols)):
        return raw
    slots = {}
    widths = {}
    for i, symbol in enumerate(symbols):
        va, width = bindings[normal_name(symbol.name)]
        end = symbols[i + 1].value if i + 1 < len(symbols) else len(section.data)
        if (symbol.storage not in (CLASS_STATIC, STORAGE_EXTERNAL) or symbol.type
                or va in slots or not 0 < width <= end - symbol.value):
            return raw
        slots[va] = symbol
        widths[symbol.index] = end - symbol.value
    before, after = {}, {}
    moved = set()
    for va, width, member in GLOBALS_NEIGHBORS:
        left, right = slots.get(va), slots.get(va + width)
        if (left is None or right is None or widths[left.index] != width
                or bindings[normal_name(left.name)][1] != width):
            return raw
        if member == "right":
            if widths[right.index] != 8 or bindings[normal_name(right.name)][1] != 8:
                return raw
            after[left.index] = right
            moved.add(right.index)
        else:
            before[right.index] = left
            moved.add(left.index)
    order = []
    for symbol in symbols:
        if symbol.index in moved:
            continue
        if symbol.index in before:
            order.append(before[symbol.index])
        order.append(symbol)
        if symbol.index in after:
            order.append(after[symbol.index])
    result = bytearray(raw)
    table, = struct.unpack_from("<I", raw, 8)
    offset = 0
    offsets = {}
    for symbol in order:
        # Slots divisible by eight preserve the alignment of every other definition.
        if (offset - symbol.value) % 8:
            return raw
        offsets[bindings[normal_name(symbol.name)][0]] = offset
        offset += widths[symbol.index]
    sizes = {va: bindings[normal_name(symbol.name)][1] for va, symbol in slots.items()}
    targets = globals_window(offsets, sizes, len(section.data))
    if targets is not None:
        targets = globals_outlist(targets, sizes, slots, len(section.data))
    else:
        targets = offsets
    for va, symbol in slots.items():
        struct.pack_into("<I", result, table + 18 * symbol.index + 8, targets[va])
    return bytes(result)


def stage_globals_neighbors(objects, out, placement):
    if not placement:
        return objects
    candidates = [p for p in objects if p.name == "globals.obj"]
    if len(candidates) != 1:
        return objects
    source, = candidates
    entries = [(va, size, name) for _, va, size, name, kind, owner in placement["symbols"]
               if owner == source.name and kind == "bss"]
    raw = source.read_bytes()
    placed = globals_neighbors(raw, entries)
    if placed == raw:
        return objects
    target = out / "globals-neighbors" / source.name
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(placed)
    return [target if p == source else p for p in objects]
