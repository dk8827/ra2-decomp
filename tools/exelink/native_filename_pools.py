# SPDX-License-Identifier: MIT
"""Retain OwnerDraw's copies of verified writable filename pools."""

from collections import defaultdict
import struct

import paths
from coff import CoffObject
from coffgen import CLASS_EXTERNAL, CLASS_STATIC, COMDAT_ANY, SCN_LNK_COMDAT, read_symbols
from hybrid import Retail
from native_comdats import reorder


# Donor, first OwnerDraw symbol, start, end (including final alignment), count.
POOLS = (
    ("mpscore.obj", "??_C@_0BC@CAIM@mpyscrnlbar10?4pcx?$AA@", 0x00835A38, 0x00835C90, 30),
    ("gdlgsupp.obj", "??_C@_09JAOK@pingr?4pcx?$AA@", 0x00835C90, 0x00835CB4, 3),
    ("gdlgsupp.obj", "??_C@_08PJPP@yrii?4pcx?$AA@", 0x00836328, 0x008363AC, 11),
    ("gdlgsupp.obj", "??_C@_08BCHM@rani?4pcx?$AA@", 0x008363AC, 0x008363B8, 1),
)
WRITABLE_STRING = 0xC0301040  # Four-byte-aligned writable COMDAT.
ASSOCIATIVE = 5


def literals(raw):
    obj = CoffObject(raw)
    table, = struct.unpack_from("<I", raw, 8)
    sections = defaultdict(list)
    dependents = set()
    for record in read_symbols(raw):
        index, name, value, number, storage, auxiliary = record
        if number <= 0:
            continue
        sections[number].append(record)
        if (value == 0 and storage == CLASS_STATIC and auxiliary == 1
                and name == obj.sections[number - 1].name):
            aux_at = table + 18 * (index + 1)
            if raw[aux_at + 14] == ASSOCIATIVE:
                dependents.add(struct.unpack_from("<h", raw, aux_at + 12)[0])

    refs = {r.symbol for sec in obj.sections for r in sec.relocs}
    found = {}
    for sec in obj.sections:
        if (sec.name != ".data" or sec.flags != WRITABLE_STRING or not sec.data
                or sec.relocs or sec.number in dependents or len(sections[sec.number]) != 2):
            continue
        definition, symbol = sorted(sections[sec.number], key=lambda r: r[4] == CLASS_EXTERNAL)
        def_idx, def_name, def_value, _, storage, aux = definition
        sym_idx, name, value, _, cls, sym_aux = symbol
        def_aux = table + 18 * (def_idx + 1)
        header = 20 + 40 * (sec.number - 1)
        if ((def_name, def_value, storage, aux) != (".data", 0, CLASS_STATIC, 1)
                or cls != CLASS_EXTERNAL or value or sym_aux or not name.startswith("??_C@")
                or raw[def_aux + 14] != COMDAT_ANY or def_idx in refs
                or struct.unpack_from("<H", raw, header + 34)[0]
                or obj.by_index[sym_idx].type):
            continue
        found[sec.number] = (name, sym_idx, def_aux, sec.data)
    return found


def match_pool(available, first, begin, end, count, read_retail):
    starts = [number for number, (name, *_) in available.items() if name == first]
    if len(starts) != 1:
        return []
    start, = starts
    run = [available.get(i) for i in range(start, start + count)]
    if any(row is None for row in run):
        return []
    payload = b"".join(data + bytes(-len(data) % 4) for _, _, _, data in run)
    if len(payload) != end - begin or payload != read_retail(begin, end - begin):
        return []
    return [(name, data) for name, _, _, data in run]


def retire_copies(raw, wanted):
    matches = defaultdict(list)
    for number, (name, index, aux, data) in literals(raw).items():
        matches[name].append((number, index, aux, data))
    copies = []
    for name, expected in wanted:
        found = matches[name]
        if len(found) != 1 or found[0][3] != expected:
            return None
        copies.append(found[0])
    if len({row[0] for row in copies}) != len(copies):
        return None

    table, = struct.unpack_from("<I", raw, 8)
    result = bytearray(raw)
    for number, index, aux, _ in copies:
        header = 20 + 40 * (number - 1)
        struct.pack_into("<I", result, header + 16, 0)
        struct.pack_into("<I", result, header + 36, WRITABLE_STRING & ~SCN_LNK_COMDAT)
        struct.pack_into("<I", result, aux, 0)
        result[aux + 14] = 0
        struct.pack_into("<Ih", result, table + 18 * index + 8, 0, 0)
    return bytes(result)


def order_options(raw, read):
    """Keep the compiled movie lists ahead of the delay table and hotkey data."""
    from coffgen import REL_DIR32
    from native_rules_data import replace_section, section_by_name, section_symbols
    from place_reconstructed import Object

    obj = Object(raw)
    section = section_by_name(obj, ".data")
    definition = obj.section_definition(section)
    if obj.lines[section.number - 1] or any(
        r.symbol == definition.index for sec in obj.coff.sections for r in sec.relocs
    ):
        return raw
    # The three MovieUnlockableInfo lists are aligned to eight bytes. Moving
    # them first eliminates the alignment word after current_selection.
    offsets = {
        "_?_adjust@?1??Normalize_Delay@OptionsClass@@QBEHH@Z@4PAY07HA": 0,
        "_?current_selection@?1??Hotkey_Dialog_Proc@@YGHPAUHWND__@@IIJ@Z@4HA": 128,
        "?Common@MovieUnlockableInfo@@2PAU1@A": 136,
        "?Allied@MovieUnlockableInfo@@2PAU1@A": 152,
        "?Soviet@MovieUnlockableInfo@@2PAU1@A": 264,
    }
    symbols = section_symbols(obj, section).values()
    if ({s.name: s.value for s in symbols} != offsets or len(section.data) != 372
            or section.data[132:136] != bytes(4) or section.data[:132] != read(0x00832D0C, 132)):
        return raw

    available = literals(raw)
    checked = bytearray(section.data[136:])
    fixups = []
    for relocation in section.relocs:
        offset = relocation.offset - 136
        target = obj.coff.by_index[relocation.symbol]
        literal = available.get(target.section)
        if (relocation.type != REL_DIR32 or not 0 <= offset <= len(checked) - 4
                or not literal or literal[1] != target.index or checked[offset:offset + 4] != bytes(4)):
            return raw
        pointer = read(0x00832C20 + offset, 4)
        if read(struct.unpack("<I", pointer)[0], len(literal[3])) != literal[3]:
            return raw
        checked[offset:offset + 4] = pointer
        fixups.append((offset, target.index, REL_DIR32))
    if len(fixups) != 34 or checked != read(0x00832C20, len(checked)):
        return raw

    hotkey = [i for i, (_, _, _, data) in available.items() if data == b"WinHotkeys\0"]
    first = [i for i, (_, _, _, data) in available.items() if data == b"Name:SovFinalMovie\0"]
    if len(hotkey) != 1 or len(first) != 1:
        return raw
    # Only reorder the string COMDATs, leaving the intervening .rdata intact.
    # A00_F00E already comes from an earlier object at 0x0082618C.
    order = [hotkey[0]] + [s.number for s in obj.coff.sections if s.name == ".data"
                           and first[0] <= s.number < hotkey[0]]
    if (len(order) != 35 or any(i not in available for i in order)
            or available[order[-1]][3] != b"A00_F00E\0"):
        return raw
    payload = b"".join(available[i][3] + bytes(-len(available[i][3]) % 4) for i in order[:-1])
    if payload != read(0x00832D90, 484):
        return raw

    for symbol in symbols:
        offset = symbol.value + (236 if symbol.value < 132 else -136)
        struct.pack_into("<I", obj.records[symbol.index], 8, offset)
    replace_section(obj, section, section.data[136:] + section.data[:132], fixups)
    packed = obj.build()
    return reorder(packed, Object(packed).coff, [order])


def order_dialog_literals(raw, read, dropdown_enabled=True):
    """Group the OwnerDraw dialog diagnostics ahead of the filename pools."""
    # The first four strings form a single 64-byte CD sequence. The movie
    # diagnostic immediately precedes the first control filename.
    addresses = (0x008357A0, 0x008357B0, 0x008357BC, 0x008357D8, 0x00835804, 0x00835958, 0x00835968)
    payloads = (b"ComboDropWin\0", b"Scrollbar\0", b"Dropd=%p  Master=%p  Dlg=%p\0",
                "...\0".encode("utf-16le"), b"msctls_hotkey32\0", b"Looping movie\n\0", b"c%ce_i.pcx\0")
    found = defaultdict(list)
    available = literals(raw)
    for number, (_, _, _, payload) in available.items():
        if payload in payloads:
            found[bytes(payload)].append(number)
    for address, payload in zip(addresses, payloads):
        aligned = payload + bytes(-len(payload) % 4)
        if len(found[payload]) != 1 or read(address, len(aligned)) != aligned:
            return raw

    combo, scroll, drop, dots, hotkey, movie, control = (found[s][0] for s in payloads)
    if not (combo + 1 == hotkey < control < dots < scroll < drop < movie):
        return raw
    # The dropdown diagnostic ends the dialog run immediately before the hotkey
    # control. VC6 emits it after the Dropd diagnostic in both profiles.
    dropdown = b"ComboBox dropdown windata = NULL\n\0"
    matches = [n for n, (_, _, _, payload) in available.items() if payload == dropdown]
    extra = []
    if (dropdown_enabled and len(matches) == 1 and matches[0] == drop + 1 < movie
            and read(0x008357E0, 36) == dropdown + bytes(2)):
        extra = matches
    # Preserve all intervening .data contributions, including type descriptors.
    obj = CoffObject(raw)
    order = []
    for section in obj.sections:
        number = section.number
        if section.name != ".data" or not hotkey <= number <= movie:
            continue
        if number == hotkey:
            order.extend((scroll, drop, dots))
            order.extend(extra)
        if number == control:
            order.append(movie)
        if number not in (scroll, drop, dots, movie) and number not in extra:
            order.append(number)
    return reorder(raw, obj, [order])


def stage(objects, out):
    if not paths.RETAIL.is_file():
        return objects
    wanted = {"ownrdraw.obj", *(row[0] for row in POOLS)}
    found = {}
    for i, path in enumerate(objects):
        if path.name in wanted:
            if path.name in found:
                return objects
            found[path.name] = (i, path)
    if found.keys() != wanted:
        return objects
    owner_index, owner = found["ownrdraw.obj"]
    retail = Retail(paths.RETAIL)
    available = literals(owner.read_bytes())
    changes = {}
    for donor, *pool in POOLS:
        index, path = found[donor]
        if index >= owner_index:
            return objects
        run = match_pool(available, *pool, retail.fill)
        if not run:
            return objects
        raw = changes[path] if path in changes else path.read_bytes()
        changed = retire_copies(raw, run)
        if changed is None:
            return objects
        changes[path] = changed

    raw = owner.read_bytes()
    ordered = order_dialog_literals(raw, retail.fill, False)
    options = [path for path in objects if path.name == "options.obj"]
    if len(options) == 1 and objects.index(options[0]) < owner_index and ordered != raw:
        # The movie table and the dropdown diagnostic together retain the
        # alignment of the following contributions.
        extended = order_dialog_literals(raw, retail.fill)
        if extended != ordered and extended != raw:
            original = options[0].read_bytes()
            updated = order_options(original, retail.fill)
            if updated != original:
                changes[options[0]] = updated
                ordered = extended
    if ordered != raw:
        changes[owner] = ordered

    directory = out / "retail-filename-pools"
    directory.mkdir(parents=True, exist_ok=True)
    replacements = {}
    for path, data in changes.items():
        staged = directory / path.name
        staged.write_bytes(data)
        replacements[path] = staged
    return [replacements.get(path, path) for path in objects]
