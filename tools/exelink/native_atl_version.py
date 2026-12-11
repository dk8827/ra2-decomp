# SPDX-License-Identifier: MIT
"""Move the compiler-emitted ATL version GUID to its native Init contribution."""

import struct

from coffgen import CLASS_EXTERNAL, REL_DIR32
from native_comdats import reorder
from native_readonly_literals import incoming, resize_readonly
from native_rules_data import section_symbols
from place_reconstructed import Object


NAME = "?GUID_ATLVer30@ATL@@3U_GUID@@A"
ADDRESS = 0x00825CD0
OWNERS = ("webbrowser.obj", "wolpersonainformation2.obj", "wonline.obj")
STARTUP = "?Startup_Chat@@YIHPAUHINSTANCE__@@@Z"
PREVIOUS = "??_C@_05HJJL@PENGO?$AA@"
BOUNDARY = "??_C@_07CNEI@Ra2ts_l?$AA@"


def stage(paths, out, read_retail):
    names = {"init.obj", *OWNERS}
    objects = {p.name: Object(p.read_bytes()) for p in paths if p.name in names}
    if objects.keys() != names or sum(p.name in names for p in paths) != len(names):
        raise ValueError("missing native ATL version GUID contributors")

    init = objects["init.obj"]
    boundary = init.externals[BOUNDARY].section
    expected = read_retail(ADDRESS, 16)
    previous, following = (init.coff.sections[init.externals[n].section - 1] for n in (PREVIOUS, BOUNDARY))
    if (previous.data != read_retail(ADDRESS - 8, 6) or following.data != read_retail(ADDRESS + 16, 8)
            or not 0 < previous.number < boundary):
        raise ValueError("unexpected ATL version GUID neighbours")
    for owner in OWNERS:
        obj = objects[owner]
        symbol = obj.externals[NAME]
        if symbol.section <= 0 or symbol.value or symbol.type or obj.extents[symbol.index]:
            raise ValueError("unexpected ATL version GUID definition")
        section = obj.coff.sections[symbol.section - 1]
        refs = set()
        if owner == "wonline.obj":
            entry = obj.externals[STARTUP]
            code = obj.coff.sections[entry.section - 1]
            offset = entry.value + 12
            retail_instruction = bytes.fromhex("C705F864B700") + struct.pack("<I", ADDRESS)
            compiler_instruction = bytes.fromhex("C7057000000000000000")
            if (not code.is_code or read_retail(0x00785376, 10) != retail_instruction
                    or code.data[offset-6:offset+4] != compiler_instruction):
                raise ValueError("unexpected ATL version GUID instruction")
            below = {r.offset: (i, r) for i, r in enumerate(code.relocs)
                     if offset - 4 <= r.offset <= offset}
            if ({at: (r.type, obj.coff.by_index[r.symbol].name) for at, (_, r) in below.items()}
                    != {offset - 4: (REL_DIR32, "?_Module@@3VCComModule@ATL@@A"),
                        offset: (REL_DIR32, NAME)}):
                raise ValueError("unexpected ATL version GUID operand")
            refs.add((code.number, below[offset][0]))
        if (section.name != ".data" or section.data != expected or section.flags != 0xC0401040
                or set(section_symbols(obj, section)) != {symbol.index} or incoming(obj, NAME) != refs):
            raise ValueError(f"unexpected ATL version GUID contribution in {owner}")
        if owner == OWNERS[0]:
            number = init.add_data_section(obj, section)
            init.add_symbol(NAME, 0, number, 0, CLASS_EXTERNAL)
            # add_data_section copies from its donor. Give the new section
            # independent mutable records before retiring the donor below.
            init.headers[-1] = init.headers[-1].copy()
            init.records[-2] = init.records[-2].copy()
        if not resize_readonly(obj, section, b"", True):
            raise ValueError("unable to retire verified ATL version GUID")
        struct.pack_into("<Ih", obj.records[symbol.index], 8, 0, 0)

    # Keep all regular Init contributions in their existing order, and insert
    # the compiled GUID immediately before the first loading-screen string.
    packed = init.build()
    targets = [s.number for s in Object(packed).coff.sections
               if s.name == ".data" and boundary <= s.number < number]
    assert targets and targets[0] == boundary
    init_raw = reorder(packed, Object(packed).coff, [[number, *targets]])
    if Object(init_raw).externals[NAME].section != boundary:
        raise ValueError("ATL version GUID ordering did not apply")
    directory = out / "retail-atl-version"
    directory.mkdir(parents=True, exist_ok=True)
    for name, obj in objects.items():
        (directory / name).write_bytes(init_raw if name == "init.obj" else obj.build())
    return [directory / p.name if p.name in names else p for p in paths]
