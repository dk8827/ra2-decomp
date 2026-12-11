# SPDX-License-Identifier: MIT
"""Place the compiled score dialog filename pointers in their retail link-order slot."""

from collections import defaultdict
import struct

from coffgen import ObjectWriter, REL_DIR32, read_symbols
from native_rules_data import replace_section, section_by_name, section_symbols
from place_reconstructed import Object


TABLE_START = 0x0082FD5C
TABLE_SIZE = 200
POOL_START = 0x00844B24
POOL_COUNT = 30
POINTER_SIZE = 4


def split(raw, placement, read_retail):
    """Keep the source-owned writable tables and split off the verified pointer pool."""
    owner = Object(raw)
    section = section_by_name(owner, ".data")
    definition = owner.section_definition(section)
    expected_sizes = (TABLE_SIZE, POOL_COUNT * POINTER_SIZE)
    if (len(section.data) != sum(expected_sizes) or owner.lines[section.number - 1]
            or any(rel.symbol == definition.index for sec in owner.coff.sections for rel in sec.relocs)):
        raise ValueError("unexpected score data contribution")
    if section.data[:TABLE_SIZE] != read_retail(TABLE_START, TABLE_SIZE):
        raise ValueError("score tables differ from retail")
    pool_bytes = section.data[TABLE_SIZE:]
    if any(pool_bytes):
        raise ValueError("score pointers carry unexpected addends")
    names = {f"?DAT_{POOL_START + POINTER_SIZE*i:08X}@@3PADA": i*POINTER_SIZE
             for i in range(POOL_COUNT)}
    symbols = {sym.name: sym for sym in section_symbols(owner, section).values()
               if sym.value >= TABLE_SIZE}
    if (symbols.keys() != names.keys() or len(section.relocs) != len(names)
            or {rel.offset for rel in section.relocs} != {TABLE_SIZE+off for off in names.values()}):
        raise ValueError("score pointer pool is incomplete")
    originals = defaultdict(set)
    for lane, address, _, name, kind, _ in placement["symbols"]:
        if lane == ".data" and kind == "string":
            originals[name].add(address)
    refs = []
    for rel in section.relocs:
        at = rel.offset - TABLE_SIZE
        target = owner.coff.by_index[rel.symbol]
        if (rel.type != REL_DIR32 or target.value != 0 or not target.name.startswith("??_C@")
                or originals[target.name] != {int.from_bytes(read_retail(POOL_START+at, POINTER_SIZE), "little")}):
            raise ValueError("score filename relocation differs from retail")
        refs.append((at, target.name, rel.type))
    for name, offset in names.items():
        symbol = symbols[name]
        if symbol.type or owner.extents[symbol.index] or symbol.value != TABLE_SIZE + offset:
            raise ValueError("score filename pointer has an unexpected symbol or offset")
        struct.pack_into("<Ih", owner.records[symbol.index], 8, 0, 0)
    replace_section(owner, section, section.data[:TABLE_SIZE], [])

    writer = ObjectWriter()
    writer.sections.append((".data", section.flags, pool_bytes, list(names), False, refs))
    pointer_object = bytearray(writer.build())
    table, = struct.unpack_from("<I", pointer_object, 8)
    for index, name, *_ in read_symbols(pointer_object):
        if name in names:
            struct.pack_into("<IhH", pointer_object, table + index*18 + 8, names[name], 1, 0)
    return owner.build(), bytes(pointer_object)


def stage(objects, out, placement, read_retail):
    """Insert the verified pool before the retail translation-unit boundary."""
    if not placement or read_retail is None:
        return objects
    scores = [index for index, path in enumerate(objects) if path.name == "mpscore.obj"]
    text_labels = [index for index, path in enumerate(objects) if path.name == "txtlabel2.obj"]
    if len(scores) != 1 or len(text_labels) != 1 or scores[0] >= text_labels[0]:
        return objects
    score, = scores
    boundary, = text_labels
    path = objects[score]
    owned, pool = split(path.read_bytes(), placement, read_retail)
    directory = out / "retail-score-storage"
    directory.mkdir(parents=True, exist_ok=True)
    new_owner = directory / path.name
    pointer_pool = directory / "ui-pointer-pools.obj"
    new_owner.write_bytes(owned)
    pointer_pool.write_bytes(pool)
    return [*objects[:score], new_owner, *objects[score+1:boundary], pointer_pool, *objects[boundary:]]
