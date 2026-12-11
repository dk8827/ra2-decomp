# SPDX-License-Identifier: MIT
"""Order compiled ordinary read-only contributions by their verified symbol slots."""

from collections import defaultdict
from hashlib import sha256
import json
import struct

from coff import CoffObject, STORAGE_EXTERNAL
from coffgen import SCN_LNK_COMDAT
from native_comdats import reorder
from native_rules_data import replace_section, section_by_name, section_symbols
from place_reconstructed import Object


def repack(raw, slots):
    """Repack one relocation-free contribution from its complete list of symbol slots.

    Each slot contains the symbol name, final offset, and number of owned bytes.
    The remaining bytes in the input must be compiler alignment zeros. All
    symbol identities and incoming relocation indices stay intact.
    """
    obj = Object(raw)
    section = section_by_name(obj, ".rdata")
    definition = obj.section_definition(section)
    if (section.flags & SCN_LNK_COMDAT or section.relocs or obj.lines[section.number - 1]
            or any(ref.symbol == definition.index for sec in obj.coff.sections for ref in sec.relocs)):
        raise ValueError("unexpected references to the constant contribution")
    definitions = section_symbols(obj, section)
    symbols = {sym.name: sym for sym in definitions.values()}
    names = {name for name, _, _ in slots}
    if symbols.keys() != names or len(definitions) != len(slots):
        raise ValueError("constant slot list differs from the compiler symbol inventory")
    original_ranges = []
    new_data = bytearray()
    for name, offset, width in slots:
        sym = symbols[name]
        start, end = sym.value, sym.value + width
        if (sym.type or obj.extents[sym.index] or width <= 0 or end > len(section.data)
                or offset < len(new_data)):
            raise ValueError(f"invalid constant payload or offset for {name}")
        original_ranges.append((start, end))
        new_data.extend(bytes(offset - len(new_data)))
        new_data.extend(section.data[start:end])
        struct.pack_into("<I", obj.records[sym.index], 8, offset)
    offset = 0
    for start, end in sorted(original_ranges):
        if start < offset or any(section.data[offset:start]):
            raise ValueError("unaccounted data between compiled constants")
        offset = end
    if any(section.data[offset:]):
        raise ValueError("unaccounted data after compiled constants")
    replace_section(obj, section, new_data, [])
    return obj.build()


def contributions(obj, lane):
    labels = defaultdict(list)
    for symbol in obj.symbols:
        if symbol.storage == STORAGE_EXTERNAL and symbol.section > 0:
            section = obj.sections[symbol.section - 1]
            if section.name == lane and section.data:
                labels[section.number].append((symbol.value, symbol.name))
    mapped = {tuple(sorted(symbols)): obj.sections[number - 1] for number, symbols in sorted(labels.items())}
    if len(mapped) != len(labels):
        raise ValueError(f"ambiguous named contribution in {lane}")
    return mapped


def fingerprint(obj, named):
    """Hash the linker-facing input semantics independently of COFF indices."""
    records = []
    for labels, section in sorted(named.items()):
        relocs = [(ref.offset, ref.type, obj.by_index[ref.symbol].name) for ref in section.relocs]
        records.append((labels, section.flags, section.data.hex(), relocs))
    return sha256(json.dumps(records, separators=(",", ":")).encode()).hexdigest()


def restore_families(raw, lanes, profile):
    obj = CoffObject(raw)
    groups = []
    for lane, variants in lanes.items():
        present = contributions(obj, lane)
        digest = fingerprint(obj, present)
        orders = [row["order"] for row in variants
                  if row["sha256"] == digest and profile in row["profiles"]]
        if len(orders) != 1:
            raise ValueError(f"no unique compiler contribution plan in {lane}: {digest}")
        order, = orders
        keys = sorted(present)
        if sorted(order) != list(range(len(keys))):
            raise ValueError(f"invalid contribution order in {lane}")
        wanted = [keys[index] for index in order]
        if list(present) != wanted:
            groups.append([present[labels].number for labels in wanted])
    return reorder(raw, obj, groups) if groups else raw


def stage(objects, out, catalogue, profile):
    layout = json.loads(catalogue.read_bytes())
    directory = out / "retail-storage-constants"
    directory.mkdir(parents=True, exist_ok=True)
    staged = []
    for path in objects:
        slots = layout["slots"].get(path.name)
        families = layout["families"].get(path.name)
        if slots is not None or families is not None:
            raw = path.read_bytes()
            if slots is not None:
                raw = repack(raw, slots)
            if families is not None:
                raw = restore_families(raw, families, profile)
            path = directory / path.name
            path.write_bytes(raw)
        staged.append(path)
    return staged
