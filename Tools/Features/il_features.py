#!/usr/bin/env python3
"""Static CIL method-body profiles for the reverse-engineering track (E1).

Reads sample bytes with dnfile/pefile only: a sample is never executed,
loaded as a module or built.  The opcode histogram is an extension/ablation
feature and is never added to the frozen capability model or the gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent
from Tools._common import write_json

DATA = ROOT / "Data"
SAMPLES = ROOT / "Samples"
CACHE_DIR = DATA / "Features" / "e1"
CLASS_DIRS = ("AsyncRAT", "OtherMalwares", "Benign")
HEADER = ("DIAGNOSTIC ONLY — E1 CIL opcode profile; extension/ablation "
          "track; not a frozen detector feature")

# CIL opcodes: byte -> (name, operand size in bytes).
OPCODES: dict[int, tuple[str, int]] = {
    0x00: ("nop", 0), 0x01: ("break", 0),
    0x02: ("ldarg.0", 0), 0x03: ("ldarg.1", 0), 0x04: ("ldarg.2", 0),
    0x05: ("ldarg.3", 0), 0x06: ("ldloc.0", 0), 0x07: ("ldloc.1", 0),
    0x08: ("ldloc.2", 0), 0x09: ("ldloc.3", 0), 0x0A: ("stloc.0", 0),
    0x0B: ("stloc.1", 0), 0x0C: ("stloc.2", 0), 0x0D: ("stloc.3", 0),
    0x0E: ("ldarg.s", 1), 0x0F: ("ldarga.s", 1), 0x10: ("starg.s", 1),
    0x11: ("ldloc.s", 1), 0x12: ("ldloca.s", 1), 0x13: ("stloc.s", 1),
    0x14: ("ldnull", 0), 0x15: ("ldc.i4.m1", 0),
    0x16: ("ldc.i4.0", 0), 0x17: ("ldc.i4.1", 0), 0x18: ("ldc.i4.2", 0),
    0x19: ("ldc.i4.3", 0), 0x1A: ("ldc.i4.4", 0), 0x1B: ("ldc.i4.5", 0),
    0x1C: ("ldc.i4.6", 0), 0x1D: ("ldc.i4.7", 0), 0x1E: ("ldc.i4.8", 0),
    0x1F: ("ldc.i4.s", 1), 0x20: ("ldc.i4", 4), 0x21: ("ldc.i8", 8),
    0x22: ("ldc.r4", 4), 0x23: ("ldc.r8", 8),
    0x25: ("dup", 0), 0x26: ("pop", 0), 0x27: ("jmp", 4),
    0x28: ("call", 4), 0x29: ("calli", 4), 0x2A: ("ret", 0),
    0x2B: ("br.s", 1), 0x2C: ("brfalse.s", 1), 0x2D: ("brtrue.s", 1),
    0x2E: ("beq.s", 1), 0x2F: ("bge.s", 1), 0x30: ("bgt.s", 1),
    0x31: ("ble.s", 1), 0x32: ("blt.s", 1), 0x33: ("bne.un.s", 1),
    0x34: ("bge.un.s", 1), 0x35: ("bgt.un.s", 1), 0x36: ("ble.un.s", 1),
    0x37: ("blt.un.s", 1),
    0x38: ("br", 4), 0x39: ("brfalse", 4), 0x3A: ("brtrue", 4),
    0x3B: ("beq", 4), 0x3C: ("bge", 4), 0x3D: ("bgt", 4),
    0x3E: ("ble", 4), 0x3F: ("blt", 4), 0x40: ("bne.un", 4),
    0x41: ("bge.un", 4), 0x42: ("bgt.un", 4), 0x43: ("ble.un", 4),
    0x44: ("blt.un", 4), 0x45: ("switch", 0),
    0x46: ("ldind.i1", 0), 0x47: ("ldind.u1", 0), 0x48: ("ldind.i2", 0),
    0x49: ("ldind.u2", 0), 0x4A: ("ldind.i4", 0), 0x4B: ("ldind.u4", 0),
    0x4C: ("ldind.i8", 0), 0x4D: ("ldind.i", 0), 0x4E: ("ldind.r4", 0),
    0x4F: ("ldind.r8", 0), 0x50: ("ldind.ref", 0), 0x51: ("stind.i1", 0),
    0x52: ("stind.i2", 0), 0x53: ("stind.i4", 0), 0x54: ("stind.i8", 0),
    0x55: ("stind.r4", 0), 0x56: ("stind.r8", 0), 0x57: ("stind.ref", 0),
    0x58: ("add", 0), 0x59: ("sub", 0), 0x5A: ("mul", 0), 0x5B: ("div", 0),
    0x5C: ("div.un", 0), 0x5D: ("rem", 0), 0x5E: ("rem.un", 0),
    0x5F: ("and", 0), 0x60: ("or", 0), 0x61: ("xor", 0), 0x62: ("shl", 0),
    0x63: ("shr", 0), 0x64: ("shr.un", 0), 0x65: ("neg", 0),
    0x66: ("not", 0), 0x67: ("conv.i1", 0), 0x68: ("conv.i2", 0),
    0x69: ("conv.i4", 0), 0x6A: ("conv.i8", 0), 0x6B: ("conv.r4", 0),
    0x6C: ("conv.r8", 0), 0x6D: ("conv.u4", 0), 0x6E: ("conv.u8", 0),
    0x6F: ("callvirt", 4), 0x70: ("cpobj", 4), 0x71: ("ldobj", 4),
    0x72: ("ldstr", 4), 0x73: ("newobj", 4), 0x74: ("castclass", 4),
    0x75: ("isinst", 4), 0x76: ("conv.r.un", 0), 0x79: ("unbox", 4),
    0x7A: ("throw", 0), 0x7B: ("ldfld", 4), 0x7C: ("ldflda", 4),
    0x7D: ("stfld", 4), 0x7E: ("ldsfld", 4), 0x7F: ("ldsflda", 4),
    0x80: ("stsfld", 4), 0x81: ("stobj", 4),
    0x82: ("conv.ovf.i1.un", 0), 0x83: ("conv.ovf.i2.un", 0),
    0x84: ("conv.ovf.i4.un", 0), 0x85: ("conv.ovf.i8.un", 0),
    0x86: ("conv.ovf.u1.un", 0), 0x87: ("conv.ovf.u2.un", 0),
    0x88: ("conv.ovf.u4.un", 0), 0x89: ("conv.ovf.u8.un", 0),
    0x8A: ("conv.ovf.i.un", 0), 0x8B: ("conv.ovf.u.un", 0),
    0x8C: ("box", 4), 0x8D: ("newarr", 4), 0x8E: ("ldlen", 0),
    0x8F: ("ldelema", 4),
    0x90: ("ldelem.i1", 0), 0x91: ("ldelem.u1", 0), 0x92: ("ldelem.i2", 0),
    0x93: ("ldelem.u2", 0), 0x94: ("ldelem.i4", 0), 0x95: ("ldelem.u4", 0),
    0x96: ("ldelem.i8", 0), 0x97: ("ldelem.i", 0), 0x98: ("ldelem.r4", 0),
    0x99: ("ldelem.r8", 0), 0x9A: ("ldelem.ref", 0), 0x9B: ("stelem.i1", 0),
    0x9C: ("stelem.i2", 0), 0x9D: ("stelem.i4", 0), 0x9E: ("stelem.i8", 0),
    0x9F: ("stelem.r4", 0), 0xA0: ("stelem.r8", 0), 0xA1: ("stelem.ref", 0),
    0xA2: ("ldelem.ref2", 0), 0xA3: ("ldelem", 4), 0xA4: ("stelem", 4),
    0xA5: ("unbox.any", 4),
    0xB3: ("conv.ovf.i1", 0), 0xB4: ("conv.ovf.u1", 0),
    0xB5: ("conv.ovf.i2", 0), 0xB6: ("conv.ovf.u2", 0),
    0xB7: ("conv.ovf.i4", 0), 0xB8: ("conv.ovf.u4", 0),
    0xB9: ("conv.ovf.i8", 0), 0xBA: ("conv.ovf.u8", 0),
    0xC2: ("refanyval", 4), 0xC3: ("ckfinite", 0), 0xC4: ("mkrefany", 4),
    0xD0: ("ldtoken", 4), 0xD1: ("conv.u2", 0), 0xD2: ("conv.u1", 0),
    0xD3: ("conv.i4", 0), 0xD4: ("conv.i8", 0), 0xD5: ("conv.i", 0),
    0xD6: ("conv.u", 0), 0xD7: ("add.ovf", 0), 0xD8: ("add.ovf.un", 0),
    0xD9: ("mul.ovf", 0), 0xDA: ("mul.ovf.un", 0), 0xDB: ("sub.ovf", 0),
    0xDC: ("sub.ovf.un", 0), 0xDD: ("endfinally", 0), 0xDE: ("leave", 4),
    0xDF: ("leave.s", 1),
}

# Two-byte opcodes: second byte -> (name, operand size).
PREFIXED: dict[int, tuple[str, int]] = {
    0x01: ("ceq", 0), 0x02: ("cgt", 0), 0x03: ("cgt.un", 0),
    0x04: ("clt", 0), 0x05: ("clt.un", 0), 0x06: ("ldftn", 4),
    0x07: ("ldvirtftn", 4), 0x09: ("ldarg", 2), 0x0A: ("ldarga", 2),
    0x0B: ("starg", 2), 0x0C: ("ldloc", 2), 0x0D: ("ldloca", 2),
    0x0E: ("stloc", 2), 0x0F: ("localloc", 0), 0x11: ("endfilter", 0),
    0x12: ("unaligned", 1), 0x13: ("volatile", 0), 0x14: ("tail", 0),
    0x15: ("initobj", 4), 0x16: ("constrained", 4), 0x17: ("cpblk", 0),
    0x18: ("initblk", 0), 0x1A: ("rethrow", 0), 0x1C: ("sizeof", 4),
    0x1D: ("refanytype", 0), 0x1E: ("readonly", 0),
}


def decode_opcodes(body: bytes) -> tuple[list[str], int]:
    """Decode a CIL method body into opcode names.

    Returns (names, unknown_count).  Decoding stops at an unknown opcode or
    when an operand would run past the end of the body; the unknown count is
    reported instead of guessed.
    """
    names: list[str] = []
    unknown = 0
    position = 0
    size = len(body)
    while position < size:
        byte = body[position]
        if byte == 0xFE:
            if position + 1 >= size:
                unknown += 1
                break
            entry = PREFIXED.get(body[position + 1])
            if entry is None:
                unknown += 1
                break
            name, operand = entry
            position += 2
        else:
            entry = OPCODES.get(byte)
            if entry is None:
                unknown += 1
                break
            name, operand = entry
            position += 1
        if name == "switch":
            if position + 4 > size:
                unknown += 1
                break
            count = int.from_bytes(body[position:position + 4], "little")
            operand = 4 + 4 * count
        if position + operand > size:
            unknown += 1
            break
        position += operand
        names.append(name)
    return names, unknown


def method_body(data: bytes) -> bytes | None:
    """Extract the IL of one method from its RVA bytes (tiny/fat header)."""
    if not data:
        return None
    flags = data[0]
    if (flags & 0x3) == 0x2:  # tiny header
        code_size = flags >> 2
        if len(data) < 1 + code_size:
            return None
        return data[1:1 + code_size]
    if len(data) < 12 or (flags & 0x3) != 0x3:
        return None
    header_size = ((int.from_bytes(data[0:2], "little") >> 12) * 4)
    code_size = int.from_bytes(data[4:8], "little")
    if header_size < 12 or len(data) < header_size + code_size:
        return None
    return data[header_size:header_size + code_size]


def il_profile(path: Path) -> dict:
    """Static opcode profile of one sample; never executed or imported."""
    import dnfile
    counts: dict[str, int] = {}
    bodies = 0
    decoded = 0
    unknown = 0
    body_sizes = []
    body_hashes = set()
    methods = 0
    try:
        pe = dnfile.dnPE(str(path))
    except Exception as exc:  # unreadable or non-PE
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    table = getattr(getattr(pe, "net", None), "mdtables", None)
    if table is None or not hasattr(table, "MethodDef"):
        return {"ok": False, "error": "no MethodDef table"}
    for row in table.MethodDef.rows:
        rva = getattr(row, "Rva", 0) or 0
        if not rva:
            continue
        methods += 1
        try:
            raw = pe.get_data(rva)
        except Exception:
            continue
        body = method_body(raw)
        if not body:
            continue
        bodies += 1
        body_sizes.append(len(body))
        body_hashes.add(hashlib.sha256(body).hexdigest())
        names, bad = decode_opcodes(body)
        unknown += bad
        decoded += len(names)
        for name in names:
            counts[name] = counts.get(name, 0) + 1
    return {
        "ok": True,
        "methods": methods,
        "bodies": bodies,
        "decoded_instructions": decoded,
        "unknown_opcodes": unknown,
        "distinct_body_hashes": len(body_hashes),
        "mean_body_size": (sum(body_sizes) / len(body_sizes)
                           if body_sizes else 0.0),
        "max_body_size": max(body_sizes) if body_sizes else 0,
        "histogram": counts,
    }


def sample_path(sha256: str) -> Path | None:
    for class_dir in CLASS_DIRS:
        candidate = SAMPLES / class_dir / f"{sha256}.exe"
        if candidate.is_file():
            return candidate
    return None


def build_cache(shas: list[str]) -> dict:
    """Parse each sample once and cache the profile under Data/Features/e1."""
    profiles: dict[str, dict] = {}
    failures: dict[str, int] = {}
    errors: list[dict] = []
    for sha256 in shas:
        path = sample_path(sha256)
        if path is None:
            profiles[sha256] = {"ok": False, "error": "sample file not found"}
            failures["sample file not found"] = failures.get(
                "sample file not found", 0) + 1
            continue
        profile = il_profile(path)
        profiles[sha256] = profile
        if not profile.get("ok"):
            key = profile.get("error", "unknown").split(":")[0]
            failures[key] = failures.get(key, 0) + 1
            if len(errors) < 20:
                errors.append({"sha256": sha256, "error": profile["error"]})
    return {"header": HEADER, "rows": len(shas),
            "ok": sum(1 for p in profiles.values() if p.get("ok")),
            "failures": failures, "errors": errors, "profiles": profiles}


def main() -> int:
    parser = argparse.ArgumentParser(description="E1 static CIL profiles")
    parser.add_argument("--out", type=Path,
                        default=CACHE_DIR / "il_features.json")
    args = parser.parse_args()
    import sqlite3
    conn = sqlite3.connect(f"file:{DATA / 'DataSet.db'}?mode=ro", uri=True)
    try:
        shas = [row[0] for row in conn.execute(
            "SELECT sha256 FROM dataset WHERE split IS NOT NULL")]
    finally:
        conn.close()
    cache = build_cache(shas)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.out, cache)
    print(json.dumps({"out": str(args.out), "rows": cache["rows"],
                      "ok": cache["ok"], "failures": cache["failures"],
                      "header": HEADER}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
