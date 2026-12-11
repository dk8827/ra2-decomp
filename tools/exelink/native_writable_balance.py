# SPDX-License-Identifier: MIT
"""Order the audited writable contributions after other COFF stages."""

import struct

from coffgen import CLASS_EXTERNAL
from data_layout import normal_name
from native_bss import reorder
from place_reconstructed import Object


BUFFERS = (
    ("?DAT_00A8F394@@3PADA", 0xA8F394, 128),
    ("?DAT_00A8F4A0@@3PADA", 0xA8F4A0, 128),
    ("?DAT_00A8F520@@3PADA", 0xA8F520, 128),
    ("?DAT_00A8F654@@3PAGA", 0xA8F654, 256),
)


def restore(raw, rows):
    """Reorder a closed zero-filled extent without moving other definitions."""
    obj = Object(raw)
    symbols = [obj.externals[name] for name, _, _ in BUFFERS]
    section_number, = {symbol.section for symbol in symbols}
    if section_number <= 0:
        raise ValueError("Init message buffers have no compiled section")
    section = obj.coff.sections[section_number - 1]
    definition = obj.section_definition(section)
    if (section.name != ".bss" or section.flags & 0x1000 or not section.flags & 0x80
            or section.relocs or obj.lines[section.number-1]
            or any(r.symbol == definition.index for part in obj.coff.sections for r in part.relocs)):
        raise ValueError("unexpected Init message section")
    desired = {name: (address, width) for name,address,width in BUFFERS}
    if any((address, size, name, "init.obj") not in rows for name,(address,size) in desired.items()):
        raise ValueError("missing Init message placement")
    begin = min(s.value for s in symbols)
    end = begin + sum(w for _, _, w in BUFFERS)
    observed = sorted((s for s in obj.coff.symbols
                       if s.section == section.number and begin <= s.value < end),
                      key=lambda s: s.value)
    if ({s.index for s in observed} != {s.index for s in symbols}
            or end > len(section.data) or any(section.data[begin:end])):
        raise ValueError("Init message extent includes another definition")
    at = begin
    for symbol in observed:
        if (symbol.type or symbol.storage != CLASS_EXTERNAL or obj.extents[symbol.index] or symbol.value != at):
            raise ValueError("Init message layout differs from its verified extent")
        at += desired[symbol.name][1]
    at = begin
    for symbol, (_, _, width) in zip(symbols, BUFFERS, strict=True):
        struct.pack_into("<I", obj.records[symbol.index], 8, at)
        at += width
    return obj.build()



EXTENTS = {
    "aircraft.obj": (0x00889E50, 136, 128),
    "coord.obj": (0x0089F680, 224, 220),
    "fog.obj": (0x008B3CC0, 180, 172),
    "light.obj": (0x00ABC9C0, 201, 197),
    "milsectmr.obj": (0x00ABEE58, 129, 125),
    "modemhst.obj": (0x00ABF090, 136, 128),
    "nulldlg.obj": (0x00AC11D0, 168, 156),
    "scroll.obj": (0x00B05628, 164, 156),
    "sidebar.obj": (0x00B078B0, 15508, 15469),
    "spawnmanager.obj": (0x00B0B808, 156, 148),
}


def stage(objects, out, placement, read_retail):
    rows = [(va, size, normal_name(name), owner) for _, va, size, name, kind, owner in placement["symbols"]
            if kind == "bss" and size]
    required = {"init.obj", *EXTENTS}
    if sum(p.name in required for p in objects) != len(required) or {p.name for p in objects} & required != required:
        raise ValueError("missing audited writable contribution")
    directory = out / "native-writable-balance"
    directory.mkdir(exist_ok=True)
    revised = []
    for path in objects:
        name = path.name
        if name not in required:
            revised.append(path)
            continue
        raw = path.read_bytes()
        if name == "init.obj":
            data = restore(raw, rows)
        else:
            first, compiled, width = EXTENTS[name]
            end = first + width
            entries = [(a, w, n) for a, w, n, owner in rows if owner == name and 0x87E000 <= a < 0xB7819C]
            if (not entries or min(a for a, _, _ in entries) != first
                    or max(a + w for a, w, _ in entries) != end
                    or any(a < end and a+w > first and owner != name for a,w,_,owner in rows)
                    or read_retail(first, width) != bytes(width)):
                raise ValueError(f"unproven writable extent in {name}")
            bindings = {n:(a,w) for a,w,n in entries}
            if len(bindings) != len(entries):
                raise ValueError(f"ambiguous writable definitions in {name}")
            data = reorder(raw, bindings, (first, end, compiled))
            if data == raw:
                raise ValueError(f"writable extent did not match the compiler contribution in {name}")
        target = directory / name
        target.write_bytes(data)
        revised.append(target)
    return revised
