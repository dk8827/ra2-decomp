# SPDX-License-Identifier: MIT
"""Restore the complete Globals BSS contribution and its two folded literals."""

import csv
import struct

from coffgen import CLASS_EXTERNAL, CLASS_STATIC, COMDAT_ANY, SCN_LNK_COMDAT
from data_layout import normal_name
from hybrid import Retail
from place_reconstructed import Object
import paths


BEGIN, END, COMPILED_SIZE = 0x008B40C8, 0x00A8EDE0, 1944654
WIDE = "??_C@_11A@?$AA?$AA@"
NARROW = "??_C@_00A@?$AA@"
WIDE_ALIAS = "?DAT_00887734@@3PAGA"
NARROW_ALIAS = "?DAT_00889F64@@3PADA"
WIDE_STORAGE = "_NoUIName_00887734"
LITERALS = {WIDE_ALIAS: (0x00887734, 2), NARROW_ALIAS: (0x00889F64, 1)}
OWNERS = {"globals.obj", "abstype.obj", "airctype.obj"}
ASSOCIATIVE = 5
RETAIL_LITERALS = {
    WIDE: LITERALS[WIDE_ALIAS][0], WIDE_STORAGE: LITERALS[WIDE_ALIAS][0],
    NARROW: LITERALS[NARROW_ALIAS][0],
    **{name: address for name, (address, _) in LITERALS.items()},
}
BSS = 0xC0400080  # Read/write, uninitialised, eight-byte-aligned.
STRING_BSS = 0xC0301080  # Read/write, uninitialised, four-byte-aligned COMDAT.


def fits(ranges, limit):
    """All identified definitions must fit without overlapping storage."""
    cursor = 0
    for offset, width in sorted(ranges):
        if offset < cursor or width < 1:
            return False
        cursor = offset + width
    return cursor <= limit


def load_layout(path):
    # Sizes are VC6 sizeof results. The pinned symbol map can include alignment
    # bytes in a symbol's size, so it verifies addresses separately.
    with path.open(newline="") as file:
        rows = [(r["symbol"], int(r["compiled_offset"], 16), int(r["retail_address"], 16), int(r["size"]))
                for r in csv.DictReader(file)]
    layout = {name: (offset, address, width) for name, offset, address, width in rows}
    if len(layout) != 137 or len(rows) != len(layout):
        return {}
    if {n: (address, width) for n, (_, address, width) in layout.items() if not BEGIN <= address < END} != LITERALS:
        return {}
    if not fits(((offset, width) for offset, _, width in layout.values()), COMPILED_SIZE):
        return {}
    placed = [(address - BEGIN, width) for name, (_, address, width) in layout.items() if name not in LITERALS]
    return layout if min(a for a, _ in placed) == 0 and fits(placed, END - BEGIN) else {}


def verified_origins(layout, placement):
    found = {}
    literal_locations = {}
    for _, va, _, name, kind, owner in placement["symbols"]:
        if BEGIN <= va < END:
            if kind != "bss" or owner != "globals.obj" or normal_name(name) in found:
                return False
            found[normal_name(name)] = va
        if kind == "bss" and normal_name(name) in RETAIL_LITERALS:
            literal_locations.setdefault(normal_name(name), set()).add(va)
    return (found == {n: a for n, (_, a, _) in layout.items() if n not in LITERALS}
            and literal_locations == {name: {address} for name, address in RETAIL_LITERALS.items()})


def section_aux(obj, section):
    if (section.name != ".bss" or section.relocs or obj.lines[section.number - 1]
            or obj.headers[section.number - 1][4]
            or any(section.number == struct.unpack_from("<h", obj.records[i + 1], 12)[0]
                   for i in obj.extents if obj.extents[i] == 1 and obj.records[i + 1][14] == ASSOCIATIVE
                   and obj.coff.by_index[i].name.startswith("."))):
        return None
    try:
        definition = obj.section_definition(section)
    except ValueError:
        return None
    if any(r.symbol == definition.index for sec in obj.coff.sections for r in sec.relocs):
        return None
    auxiliary = obj.records[definition.index + 1]
    if struct.unpack_from("<IHH", auxiliary) != (len(section.data), 0, 0):
        return None
    return auxiliary


def demote(obj, symbol):
    struct.pack_into("<Ih", obj.records[symbol.index], 8, 0, 0)


def public_data(obj, symbol):
    return symbol.storage == CLASS_EXTERNAL and not (symbol.type or obj.extents[symbol.index])


def order_globals(obj, layout):
    sections = [s for s in obj.coff.sections if s.name == ".bss" and s.data and not s.flags & SCN_LNK_COMDAT]
    if len(sections) != 1:
        return False
    section, = sections
    if section.flags != BSS or len(section.data) != COMPILED_SIZE:
        return False
    definitions = [s for s in obj.coff.symbols if s.section == section.number and s.name != ".bss"]
    symbols = {normal_name(s.name): s for s in definitions}
    if (len(symbols) != len(definitions) or symbols.keys() != layout.keys()
            or any(s.type or obj.extents[s.index] or s.storage not in (CLASS_STATIC, CLASS_EXTERNAL)
                   for s in definitions)
            or any(not public_data(obj, symbols[n]) for n in LITERALS)):
        return False
    if any(symbols[n].value != offset for n, (offset, _, _) in layout.items()):
        return False
    auxiliary = section_aux(obj, section)
    if auxiliary is None or auxiliary[14]:
        return False
    for name, (_, address, _) in layout.items():
        if name in LITERALS:
            demote(obj, symbols[name])
        else:
            struct.pack_into("<I", obj.records[symbols[name].index], 8, address - BEGIN)
    struct.pack_into("<I", auxiliary, 0, END - BEGIN)
    obj.data[section.number - 1] = bytes(END - BEGIN)
    return True


def check_literal(obj, symbol, expected_size):
    section = obj.coff.sections[symbol.section - 1]
    if (symbol.value or not public_data(obj, symbol) or section.flags != STRING_BSS
            or section.data != bytes(expected_size)
            or {s.name for s in obj.coff.symbols if s.section == section.number} != {".bss", symbol.name}):
        return None
    auxiliary = section_aux(obj, section)
    return (section, auxiliary) if auxiliary is not None and auxiliary[14] == COMDAT_ANY else None


def retire_wide(obj, symbol):
    checked = check_literal(obj, symbol, 2)
    if checked is None:
        return False
    section, auxiliary = checked
    demote(obj, symbol)
    struct.pack_into("<I", auxiliary, 0, 0)
    auxiliary[14] = 0
    obj.data[section.number - 1] = b""
    obj.headers[section.number - 1][9] &= ~SCN_LNK_COMDAT
    return True


def bind_wide(obj):
    labels = [s for s in obj.coff.symbols if s.name == WIDE_STORAGE]
    if len(labels) != 1:
        return False
    symbol, = labels
    if (symbol.section <= 0 or symbol.value != 36 or symbol.type or symbol.storage != CLASS_STATIC
            or obj.extents[symbol.index] or WIDE_ALIAS in obj.externals):
        return False
    section = obj.coff.sections[symbol.section - 1]
    if section.flags != BSS or len(section.data) != 112:
        return False
    for alias in (WIDE, WIDE_ALIAS):
        obj.add_symbol(alias, symbol.value, symbol.section, 0, CLASS_EXTERNAL)
    return True


def stage(objects, out, placement):
    if not placement or not paths.RETAIL.is_file():
        return objects
    owners = {p.name: p for p in objects if p.name in OWNERS}
    if owners.keys() != OWNERS or sum(p.name in OWNERS for p in objects) != len(OWNERS):
        return objects
    layout = load_layout(paths.ROOT / "data/native_globals_layout.csv")
    if not layout or not verified_origins(layout, placement):
        return objects
    retail = Retail(paths.RETAIL)
    data_start, virtual_size, _, raw_size = retail.by_name[".data"]
    if (not data_start + raw_size <= BEGIN < END <= data_start + virtual_size
            or any(any(retail.fill(a, w)) for a, w in LITERALS.values())):
        return objects
    staged = {}
    narrow_owner = owners["airctype.obj"]
    before_narrow = True
    for path in objects:
        raw = path.read_bytes()
        if path == narrow_owner:
            before_narrow = False
        wanted = (path.name in OWNERS or WIDE.encode() + b"\0" in raw
                  or (before_narrow and NARROW.encode() + b"\0" in raw))
        if not wanted:
            continue
        obj = Object(raw)
        narrow = obj.externals.get(NARROW)
        if before_narrow and narrow is not None and narrow.section > 0:
            return objects
        wide = obj.externals.get(WIDE)
        changed = wide is not None and wide.section > 0
        if changed and not retire_wide(obj, wide):
            return objects
        if path.name == "globals.obj" and not order_globals(obj, layout):
            return objects
        if path.name == "abstype.obj" and not bind_wide(obj):
            return objects
        if path == narrow_owner:
            if (narrow is None or narrow.section <= 0 or NARROW_ALIAS in obj.externals
                    or check_literal(obj, narrow, 1) is None):
                return objects
            obj.add_symbol(NARROW_ALIAS, 0, narrow.section, 0, CLASS_EXTERNAL)
        if changed or path.name in OWNERS:
            staged[path] = obj.build()
    directory = out / "retail-globals"
    if len({p.name for p in staged}) != len(staged):
        return objects
    directory.mkdir(exist_ok=True)
    for path, raw in staged.items():
        (directory / path.name).write_bytes(raw)
    return [directory / p.name if p in staged else p for p in objects]
