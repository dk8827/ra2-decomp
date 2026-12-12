# SPDX-License-Identifier: MIT
"""Place the sidebar animation name and startup settings with their retail users."""

import struct

from coffgen import ObjectWriter, REL_DIR32, SCN_LNK_COMDAT, read_symbols
from native_readonly_literals import incoming, verified_operand
from native_rules_data import replace_section, section_by_name, section_symbols
from native_table_order import verify_section
from place_reconstructed import Object


ANIMATION = "?DAT_00833674@@3PBDB"
VIDEO = "?bVideoBackBuffer@Game@@3_NA"
AUDIO = "?AudioAllowed@@3HA"
USES = (
    ("ownrdraw.obj", ANIMATION, 0x00833674,
     (("?FUN_00603870@@YIPAVSHPStruct@@PAUHWND__@@0AA_N@Z", 0x006039FC),)),
    ("init.obj", VIDEO, 0x00840A6C,
     (("?Allocate_Surfaces@@YI_NABV?$TRect@H@@000_N@Z", 0x005340C1),)),
    ("init.obj", AUDIO, 0x00840A70,
     (("?Init_Game@@YIHHQAPAD@Z", 0x0052BBC3), ("?Parse_Command_Line@@YI_NHQAPAD@Z", 0x0052F6DC))),
)


def data_object(sections, offsets):
    writer = ObjectWriter()
    writer.sections.extend(sections)
    raw = bytearray(writer.build())
    table, = struct.unpack_from("<I", raw, 8)
    for index, name, *_ in read_symbols(raw):
        if name in offsets:
            # ObjectWriter defaults to function symbols. These are data.
            struct.pack_into("<IhH", raw, table + 18 * index + 8, *offsets[name], 0)
    return bytes(raw)


def sidebar(obj, read):
    section = section_by_name(obj, ".data")
    verify_section(obj, section)
    pointer = obj.externals[ANIMATION]
    fixup, = (r for r in section.relocs if r.offset == pointer.value)
    name = obj.coff.by_index[fixup.symbol]
    literal = obj.coff.sections[name.section - 1]
    verify_section(obj, literal)
    if (pointer.section != section.number or pointer.value + 4 != len(section.data)
            or section.data[-4:] != bytes(4) or fixup.type != REL_DIR32 or name.value
            or name.section <= 0 or literal.name != ".data" or not literal.flags & SCN_LNK_COMDAT
            or literal.relocs or set(section_symbols(obj, literal)) != {name.index}
            or literal.data != b"SDWRNANM.SHP\0" or literal.data != read(0x00833688, 13)
            or read(0x00833674, 4) != struct.pack("<I", 0x00833688)
            or any(r.symbol == name.index and r != fixup for s in obj.coff.sections
                   if not s.name.startswith(".debug") for r in s.relocs)):
        raise ValueError("unexpected sidebar animation definition")
    for symbol in (pointer, name):
        struct.pack_into("<Ih", obj.records[symbol.index], 8, 0, 0)
    replace_section(obj, section, section.data[:-4],
                    [(r.offset, r.symbol, r.type) for r in section.relocs if r != fixup])
    replace_section(obj, literal, b"", [])
    obj.headers[literal.number - 1][9] &= ~SCN_LNK_COMDAT
    obj.records[obj.section_definition(literal).index + 1][14] = 0
    return data_object([
        (".data", section.flags, section.data[-4:], [ANIMATION], False, [(0, name.name, REL_DIR32)]),
        (".data", literal.flags & ~SCN_LNK_COMDAT, literal.data, [name.name], False),
    ], {ANIMATION: (0, 1), name.name: (0, 2)})


def settings(obj, read):
    section = section_by_name(obj, ".data")
    verify_section(obj, section)
    symbols = section_symbols(obj, section).values()
    first = [s for s in symbols if s.value < 8]
    payload = section.data[4:8] + section.data[:4]
    if (len(first) != 2 or {s.name: s.value for s in first} != {AUDIO: 0, VIDEO: 4}
            or payload != read(0x00840A6C, 8) or any(r.offset < 8 for r in section.relocs)):
        raise ValueError("unexpected startup definitions")
    for symbol in symbols:
        if symbol.value < 8:
            struct.pack_into("<Ih", obj.records[symbol.index], 8, 0, 0)
        else:
            struct.pack_into("<I", obj.records[symbol.index], 8, symbol.value - 8)
    replace_section(obj, section, section.data[8:],
                    [(r.offset - 8, r.symbol, r.type) for r in section.relocs])
    return data_object([(".data", section.flags, payload, [VIDEO, AUDIO], False)],
                       {VIDEO: (0, 1), AUDIO: (4, 1)})


def verified_store(obj, starts, read):
    # Immediately preceded by Get_Bool's relative call operand. Its last
    # byte differs before LINK, so check the store and the following push.
    start = starts.get("_WinMain@16")
    fn = obj.externals.get("_WinMain@16")
    if start is None or fn is None or fn.section <= 0:
        return False
    pos = fn.value + 0x006BC0E2 - start
    sec = obj.coff.sections[fn.section - 1]
    sites = incoming(obj, VIDEO)
    if not sec.is_code or len(sites) != 1 or pos <= 0:
        return False
    (number, index), = sites
    return (number == fn.section and sec.relocs[index].offset == pos
            and sec.relocs[index].type == REL_DIR32
            and sec.data[pos - 1:pos + 6] == b"\xa2" + bytes(4) + b"\x6a\x00"
            and read(0x006BC0E1, 7) == b"\xa2" + struct.pack("<I", 0x00840A6C) + b"\x6a\x00")


def stage(objects, out, rows, read):
    needed = {"globals.obj", "init.obj", "ownrdraw.obj", "startup.obj"}
    selected = [p for p in objects if p.name in needed]
    owners = {p.name: Object(p.read_bytes()) for p in selected}
    if len(selected) != len(needed) or owners.keys() != needed:
        return objects
    starts = {row["symbol"]: row["address"] for row in rows}
    for owner, name, address, sites in USES:
        obj = owners[owner]
        # A call or branch may follow immediately, with its own relocation.
        actual = {verified_operand(obj, f, site, address, name, starts, read, suffix_size=1)
                  for f, site in sites}
        if None in actual or len(actual) != len(sites) or actual != incoming(obj, name):
            return objects
    if not verified_store(owners["startup.obj"], starts, read):
        return objects
    animation = sidebar(owners["globals.obj"], read)
    flags = settings(owners["init.obj"], read)
    directory = out / "retail-startup-storage"
    directory.mkdir(parents=True, exist_ok=True)
    staged = []
    for path in objects:
        if path.name in ("globals.obj", "init.obj"):
            path = directory / path.name
            path.write_bytes(owners[path.name].build())
        if path.name in ("ownrdraw.obj", "startup.obj"):
            sidebar_name = path.name == "ownrdraw.obj"
            extra = directory / ("ownrdraw-sidebar-animation.obj" if sidebar_name else "startup-init-flags.obj")
            extra.write_bytes(animation if sidebar_name else flags)
            staged.append(extra)
        staged.append(path)
    return staged
