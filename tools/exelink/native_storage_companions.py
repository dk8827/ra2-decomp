# SPDX-License-Identifier: MIT
"""Restore verified ATL GUIDs, shared scalars and LAN string identities."""

from bisect import bisect_right
import struct

from coffgen import CLASS_EXTERNAL, COMDAT_ANY, REL_DIR32, SCN_LNK_COMDAT
from implib import _Names, _coff, _sym
from native_readonly_literals import incoming, read_scalar, resize_readonly, verified_operand
from native_rules_data import c_string, pointer_string, section_symbols
from place_reconstructed import Object


ATL_NAMES = ("_IID_IDocHostUIHandlerDispatch", "_IID_IInternalConnection")
ATL_OWNERS = ("webbrowser.obj", "wolpersonainformation2.obj", "wonline.obj")
SCALARS = (
    ("particle.obj", "__real@8@3ff9a3d70a3d70a3d800", 0x007EFB40, 8,
     {"particle.obj": (0x0062CB5B,)}),
    ("vein.obj", "__real@8@3ffbccccccccccccd000", 0x007F6628, 8,
     {"vein.obj": (0x0074D211,)}),
    ("techno.obj", "__real@4@3ff8a3d70a0000000000", 0x007F4E34, 4,
     {"techno.obj": (0x006F487C, 0x00708B00, 0x0070B3DF)}),
    ("techno.obj", "__real@4@3ff9a3d70a0000000000", 0x007F4E38, 4,
     {"techno.obj": (0x006F7D46,), "unit.obj": (0x0073B063,)}),
)
DIGEST_USES = {
    "netshare.obj": (0x005E5330,),
    "sendfile.obj": (0x0069535E,),
    "session.obj": (0x0069987F, 0x0069A088, 0x0069A8AF),
    "wonline.obj": (0x007A0A73,),
}
DIGEST_LITERAL = "??_C@_01FBAH@1?$AA@"
DIGEST_SYMBOL = "?RawScenarioDigestKey@@3QBDB"
DIGEST_ADDRESS = 0x00831898


def put_name(obj, symbol, name):
    struct.pack_into("<II", obj.records[symbol.index], 0, 0, len(obj.strings))
    obj.strings.extend(name.encode("latin-1") + b"\0")


def atl_guid_object(objects, read_retail):
    content = bytearray()
    for index, name in enumerate(ATL_NAMES):
        for owner in ATL_OWNERS:
            obj = objects[owner]
            item = read_scalar(obj, name, 16, 0x007EB788 + 16 * index, read_retail)
            if item is None:
                raise ValueError(f"{owner}: missing verified ATL GUID {name}")
            symbol, section, payload = item
            if (symbol.value or set(section_symbols(obj, section)) != {symbol.index}
                    or not resize_readonly(obj, section, b"", True)):
                raise ValueError(f"{owner}: unexpected ATL GUID contribution for {name}")
            struct.pack_into("<Ih", obj.records[symbol.index], 8, 0, 0)
        content.extend(payload)
    # Each validated source definition provides the same 16 bytes.
    names = _Names()
    exports = [_sym(names, name, i * 16, 1, CLASS_EXTERNAL) for i, name in enumerate(ATL_NAMES)]
    return _coff([(".rdata", 0x40400040, bytes(content), [])], exports, bytes(names.table))


def pointer_sites(obj, owner, symbol, sites, functions, starts, address, read_retail):
    matches = set()
    for site in sites:
        function = functions(owner, site)
        begin = starts[function]
        entry = obj.externals[function]
        section = obj.coff.sections[entry.section - 1]
        offset = site - begin + entry.value
        expected = struct.pack("<I", address)
        if (offset <= 0 or read_retail(site - 1, 5) != b"\x68" + expected
                or section.data[offset - 1:offset + 4] != b"\x68" + bytes(4)):
            raise ValueError(f"{owner}: unexpected digest operand at 0x{site:08X}")
        index, = [i for i, rel in enumerate(section.relocs)
                  if (rel.offset, rel.type, obj.coff.by_index[rel.symbol].name) == (offset, REL_DIR32, symbol)]
        matches.add((section.number, index))
    return matches


def redirect(obj, sites, new):
    for number, index in sites:
        offset, _, kind = obj.relocations[number - 1][index]
        obj.relocations[number - 1][index] = offset, new, kind


def separate_digest(objects, functions, starts, read_retail):
    matches = {}
    for owner, sites in DIGEST_USES.items():
        obj = objects[owner]
        symbol = obj.externals[DIGEST_LITERAL]
        section = obj.coff.sections[symbol.section - 1]
        if (symbol.section <= 0 or symbol.value or symbol.type or obj.extents[symbol.index]
                or section.name != ".data" or section.relocs or not section.flags & SCN_LNK_COMDAT
                or section.data != read_retail(DIGEST_ADDRESS, 2)):
            raise ValueError(f"{owner}: unexpected digest literal")
        locations = pointer_sites(obj, owner, DIGEST_LITERAL, sites, functions, starts,
                                  DIGEST_ADDRESS, read_retail)
        if incoming(obj, DIGEST_LITERAL) != locations:
            raise ValueError(f"{owner}: unverified digest operand")
        matches[owner] = locations
    for owner, locations in matches.items():
        obj = objects[owner]
        if owner == "netshare.obj":
            put_name(obj, obj.externals[DIGEST_LITERAL], DIGEST_SYMBOL)
        else:
            redirect(obj, locations, obj.add_symbol(DIGEST_SYMBOL, 0, 0, 0, CLASS_EXTERNAL))


def separate_scalars(objects, functions, starts, read_retail):
    # Resolve all original references before mutating the COFF symbol names.
    for owner, literal, address, width, consumers in SCALARS:
        obj = objects[owner]
        extracted = read_scalar(obj, literal, width, address, read_retail)
        if extracted is None:
            raise ValueError(f"{owner}: missing scalar {literal}")
        symbol, section, _ = extracted
        if symbol.value or len(section.data) != width or not section.flags & SCN_LNK_COMDAT:
            raise ValueError(f"{owner}: unexpected scalar contribution for {literal}")
        definition = obj.section_definition(section)
        if obj.records[definition.index + 1][14] != COMDAT_ANY:
            raise ValueError(f"{owner}: scalar is not selectable")
        name = f"_retail_scalar_{address:08X}"
        for caller, sites in consumers.items():
            other = objects[caller]
            chosen = {verified_operand(other, functions(caller, site), site, address, literal, starts, read_retail)
                      for site in sites}
            if None in chosen or len(chosen) != len(sites) or incoming(other, literal) != chosen:
                raise ValueError(f"{caller}: unverified scalar operands for {literal}")
            if caller != owner:
                redirect(other, chosen, other.add_symbol(name, 0, 0, 0, CLASS_EXTERNAL))
        put_name(obj, symbol, name)


def lobby_icons(obj, read_retail):
    names = _Names()
    symbols, relocs = [], []
    for index, (old, name) in enumerate((("CC", "host"), ("D0", "accept"))):
        symbol = obj.externals[f"?DAT_008316{old}@@3PADA"]
        section = obj.coff.sections[symbol.section - 1]
        reloc, = [r for r in section.relocs if r.offset == symbol.value]
        value = read_retail(0x0083126C + index * 4, 4)
        referenced = c_string(read_retail, int.from_bytes(value, "little"), 16)
        actual = pointer_string(obj, section, symbol.value, reloc)
        if (section.name != ".data" or read_retail(0x008316CC + index * 4, 4) != value
                or actual != referenced):
            raise ValueError("LAN lobby pointer differs from retail")
        symbols.append(_sym(names, f"_retail_netdlg2_{name}_icon", index * 4, 1, CLASS_EXTERNAL))
    for index, old in enumerate(("CC", "D0")):
        symbol = obj.externals[f"?DAT_008316{old}@@3PADA"]
        section = obj.coff.sections[symbol.section - 1]
        reloc, = [r for r in section.relocs if r.offset == symbol.value]
        target = obj.coff.by_index[reloc.symbol]
        relocs.append((index * 4, len(symbols), REL_DIR32))
        symbols.append(_sym(names, target.name, 0, 0, CLASS_EXTERNAL))
    return _coff([(".data", 0xC0300040, bytes(8), relocs)], symbols, bytes(names.table))


def stage(paths, out, rows, read_retail):
    if read_retail is None:
        return paths
    required = set(ATL_OWNERS) | DIGEST_USES.keys() | {
        candidate for owner, _, _, _, callers in SCALARS for candidate in (owner, *callers)
    }
    boundaries = {"init.obj", "netdlg2.obj"}
    if not (required | boundaries) <= {path.name for path in paths}:
        raise ValueError("missing storage companion object")
    definition_rows = sorted(rows, key=lambda row: row["address"])
    addresses = [row["address"] for row in definition_rows]
    starts = {row["symbol"]: row["address"] for row in definition_rows}

    def functions(owner, site):
        rank = bisect_right(addresses, site) - 1
        row = definition_rows[rank]
        if (rank < 0 or row["source"].rsplit("/", 1)[-1][:-4] + ".obj" != owner
                or site + 4 > row["address"] + row["size"]):
            raise ValueError(f"{owner}: missing containing function at 0x{site:08X}")
        return row["symbol"]

    objects = {path.name: Object(path.read_bytes()) for path in paths if path.name in required}
    atl = atl_guid_object(objects, read_retail)
    separate_scalars(objects, functions, starts, read_retail)
    separate_digest(objects, functions, starts, read_retail)
    icons = lobby_icons(objects["netshare.obj"], read_retail)
    directory = out / "retail-storage-companions"
    directory.mkdir(parents=True, exist_ok=True)
    inserts = dict(zip(("init.obj", "netdlg2.obj"),
                       (directory / "atl-early.obj", directory / "lobby-icons.obj"), strict=True))
    inserts["init.obj"].write_bytes(atl)
    inserts["netdlg2.obj"].write_bytes(icons)
    staged = []
    for path in paths:
        if path.name in inserts:
            staged.append(inserts[path.name])
        if path.name in objects:
            changed = directory / path.name
            changed.write_bytes(objects[path.name].build())
            staged.append(changed)
        else:
            staged.append(path)
    return staged
