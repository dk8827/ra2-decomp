# SPDX-License-Identifier: MIT
"""Order the source-defined OwnerDraw filename pointers and local state."""

import struct

from coffgen import SCN_LNK_COMDAT
from native_comdats import reorder
from native_rules_data import c_string, pointer_string, replace_section, section_by_name, section_symbols
from place_reconstructed import Object


POINTERS = 0x00833654
FIRST_FILENAME = 0x00833688
FILENAME_END = 0x00833709
STATE = (
    ("_?was_in_focus@", 0x00833678, 1),
    ("_?min_update_rect@", 0x0083367C, 8),
    ("_?_prev_state@", 0x00833684, 1),
)


def restore(raw, read_retail):
    owner = Object(raw)
    section = section_by_name(owner, ".data")
    definition = owner.section_definition(section)
    if (owner.lines[section.number - 1] or
            any(ref.symbol == definition.index for sec in owner.coff.sections for ref in sec.relocs)):
        raise ValueError("unexpected OwnerDraw data section references")
    definitions = section_symbols(owner, section)
    symbols = {s.name: s for s in definitions.values()}
    by_offset = {r.offset: r for r in section.relocs}
    if len(definitions) != 12 or len(symbols) != 12 or len(by_offset) != 9 or len(section.relocs) != 9:
        raise ValueError("OwnerDraw filename pointer or local state inventory changed")
    if any(s.type or owner.extents[s.index] for s in definitions.values()):
        raise ValueError("unexpected OwnerDraw data symbol type")

    payload = bytearray(FIRST_FILENAME - POINTERS)
    literal_sections = {}
    refs, source_ranges = [], []
    for va in range(POINTERS, POINTERS + 36, 4):
        symbol = symbols[f"?DAT_{va:08X}@@3PBDB"]
        reference = by_offset[symbol.value]
        target_address, = struct.unpack("<I", read_retail(va, 4))
        expected = c_string(read_retail, target_address, 20)
        actual = pointer_string(owner, section, symbol.value, reference)
        target = owner.coff.by_index[reference.symbol]
        literal = owner.coff.sections[target.section - 1]
        if (actual != expected or not literal.flags & SCN_LNK_COMDAT or literal.name != ".data"
                or target.value != 0 or literal.data != actual or target_address in literal_sections):
            raise ValueError(f"unverified OwnerDraw filename at 0x{target_address:08X}")
        literal_sections[target_address] = (literal.number, len(actual))
        refs.append((va - POINTERS, reference.symbol, reference.type))
        source_ranges.append((symbol.value, symbol.value + 4))
        struct.pack_into("<I", owner.records[symbol.index], 8, va - POINTERS)

    for prefix, va, width in STATE:
        symbol, = [s for s in definitions.values() if s.name.startswith(prefix)]
        data = section.data[symbol.value:symbol.value + width]
        if data != read_retail(va, width):
            raise ValueError(f"unexpected OwnerDraw local content at 0x{va:08X}")
        offset = va - POINTERS
        payload[offset:offset + width] = data
        source_ranges.append((symbol.value, symbol.value + width))
        struct.pack_into("<I", owner.records[symbol.index], 8, offset)

    end = 0
    for start, stop in sorted(source_ranges):
        if start < end or any(section.data[end:start]):
            raise ValueError("unaccounted OwnerDraw writable data")
        end = stop
    if any(section.data[end:]):
        raise ValueError("unaccounted OwnerDraw data tail")

    cursor = FIRST_FILENAME
    for va, (_, width) in sorted(literal_sections.items()):
        if va != cursor:
            raise ValueError("unexpected gap between OwnerDraw filenames")
        cursor = (va + width + 3) & ~3
    if va + width != FILENAME_END:
        raise ValueError("unexpected OwnerDraw filename extent")
    replace_section(owner, section, payload, refs)
    # The retail contribution begins at a four-byte boundary. Its largest
    # scalar is a Win32 POINT consisting of two four-byte-aligned longs.
    if owner.headers[section.number - 1][-1] != 0xC0400040:
        raise ValueError("unexpected OwnerDraw layout alignment")
    owner.headers[section.number - 1][-1] = 0xC0300040
    packed = owner.build()
    obj = Object(packed).coff
    group = [n for _, (n, _) in sorted(literal_sections.items())]
    return reorder(packed, obj, [group])


def stage(paths, out, read_retail):
    path, = [item for item in paths if item.name == "ownrdraw.obj"]
    directory = out / "retail-ownrdraw-storage"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / path.name
    target.write_bytes(restore(path.read_bytes(), read_retail))
    return [target if item == path else item for item in paths]
