# SPDX-License-Identifier: MIT
"""Place the compiled Options movie tables before its two writable local statics."""

import struct

from coffgen import REL_DIR32
from native_rules_data import c_string, pointer_string, replace_section, section_by_name, section_symbols
from place_reconstructed import Object

BASE = 0x00832C20
SLOTS = (
    ("?Common@MovieUnlockableInfo@@2PAU1@A", 16),
    ("?Allied@MovieUnlockableInfo@@2PAU1@A", 112),
    ("?Soviet@MovieUnlockableInfo@@2PAU1@A", 108),
    ("_?_adjust@?1??Normalize_Delay@OptionsClass@@QBEHH@Z@4PAY07HA", 128),
    ("_?current_selection@?1??Hotkey_Dialog_Proc@@YGHPAUHWND__@@IIJ@Z@4HA", 4),
)


def restore(raw, read_retail):
    obj = Object(raw)
    section = section_by_name(obj, ".data")
    definition = obj.section_definition(section)
    if (obj.lines[section.number - 1] or
            any(ref.symbol == definition.index for part in obj.coff.sections for ref in part.relocs)):
        raise ValueError("unexpected references to the Options writable contribution")
    symbols = {sym.name: sym for sym in section_symbols(obj, section).values()}
    if (len(symbols) != len(SLOTS) or symbols.keys() != {name for name, _ in SLOTS}
            or any(sym.type or obj.extents[sym.index] for sym in symbols.values())):
        raise ValueError("unexpected Options writable definitions")
    if len(section.data) != sum(size for _, size in SLOTS) + 4:
        raise ValueError("unexpected Options writable width")
    inputs = sorted((symbols[name].value, size) for name, size in SLOTS)
    end = 0
    for start, size in inputs:
        if not 0 <= start - end <= 4 or any(section.data[end:start]):
            raise ValueError("Options writable definitions overlap or leave non-padding bytes")
        end = start + size
    if any(section.data[end:]):
        raise ValueError("Options writable section ends with unexpected bytes")
    references = {ref.offset: ref for ref in section.relocs}
    if len(references) != len(section.relocs):
        raise ValueError("duplicate Options pointer relocation")
    payload = bytearray()
    moves = []
    for name, size in SLOTS:
        symbol = symbols[name]
        start = symbol.value
        destination = len(payload)
        source = section.data[start:start + size]
        address = BASE + destination
        verified = bytearray(read_retail(address, size))
        for off in sorted(ref for ref in references if start <= ref < start + size):
            relative = off - start
            reference = references.pop(off)
            if relative + 4 > size or not name.startswith(("?Common@", "?Allied@", "?Soviet@")):
                raise ValueError("unexpected Options writable relocation")
            if reference.type != REL_DIR32:
                raise ValueError("unexpected Options movie pointer encoding")
            literal = pointer_string(obj, section, off, reference)
            expected_address, = struct.unpack_from("<I", verified, relative)
            if c_string(read_retail, expected_address, 64) != literal:
                raise ValueError("Options movie pointer does not match its retail string")
            verified[relative:relative + 4] = bytes(4)
            moves.append((destination + relative, reference.symbol, reference.type))
        if source != verified:
            raise ValueError("Options writable table contents do not match retail")
        payload.extend(source)
        struct.pack_into("<I", obj.records[symbol.index], 8, destination)
    if references:
        raise ValueError("unowned Options writable relocations")
    payload.extend(bytes(len(section.data) - len(payload)))
    replace_section(obj, section, payload, moves)
    return obj.build()


def stage(objects, out, read_retail):
    matches = [path for path in objects if path.name == "options.obj"]
    if len(matches) != 1:
        return objects
    source, = matches
    directory = out / "retail-options-tables"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / source.name
    target.write_bytes(restore(source.read_bytes(), read_retail))
    return [target if path == source else path for path in objects]
