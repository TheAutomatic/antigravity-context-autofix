#!/usr/bin/env python3
"""
Automatic Go pclntab locator and context/rules patcher for Antigravity:
- Supports Windows x86_64 and ARM64 PE (agy.exe for Antigravity IDE + CLI, language_server.exe for Antigravity Desktop)
- Supports macOS ARM64 and x86_64 Mach-O (agy / language_server), with ad-hoc signing before replacement
- Supports Linux x86_64 ELF and Linux ARM64 (aarch64) ELF (agy / language_server)
- Zero third-party dependencies (Python 3 standard library only)

What it patches (dynamically located via Go 1.20+ pclntab & getter instruction decoding):
1. applyFeatureProviderCheckpointOverrideConfig -> jumps to a trampoline placed at +0x20 of an unreferenced
   (*CheckpointConfig) setter (SetSessionSummaryPromptOverride first, then any uncalled Set* method)
2. that setter -> returns at entry; hosts the universal 1M context trampoline
   Sets max_token_limit to the selected budget after the feature config merge while keeping hooks.checkpointNeeded and ClampCheckpointConfigForModelInfo intact
3. readGlobalRules / parseRuleFile / convertSkillPath (or workflowSpecFromParsed in 1.5.25+/2.38+) -> per-file byte limit 24000 -> 1048576 (1 MiB)
4. computeTruncatedCustomizations (or applyTruncation in 1.5.25+) -> rules & customizations token budgets 20000 -> 131072 tokens
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import locale
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TARGET_FUNCS = {
    "GetPlannerConfig": "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CascadeConfig).GetPlannerConfig",
    "GetPlanModel": "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CascadePlannerConfig).GetPlanModel",
    "GetMaxTokenLimit": "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).GetMaxTokenLimit",
    "applyOverride": "google3/third_party/jetski/cortex/config/config.applyFeatureProviderCheckpointOverrideConfig",
    "checkpointNeeded": "google3/third_party/oneharness/internal/core/hooks/hooks.checkpointNeeded",
    "readGlobalRules": "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).readGlobalRules",
    "parseRuleFile": "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).parseRuleFile",
    "convertSkillPath": "google3/third_party/jetski/cortex/customizations/customizations.convertSkillPath",
    "computeTruncated": "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).computeTruncatedCustomizations",
}

TARGET_FUNC_ALIASES = {
    "checkpointNeeded": (
        "google3/third_party/oneharness/internal/hooks/hooks.checkpointNeeded",
    ),
    "convertSkillPath": (
        "google3/third_party/jetski/cortex/customizations/customizations.workflowSpecFromParsed",
    ),
    "computeTruncated": (
        "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).applyTruncation",
    ),
}

# The trampoline overwrites one unreferenced function entry and 46 (x86_64)
# or 48 (arm64) bytes at +0x20, so the host must stay byte-exactly restorable and
# must never be reached. Preferred hosts are CheckpointConfig setters that
# 1.4.12 and 1.5.0 builds never call; other builds let the linker drop them, so
# any remaining (*CheckpointConfig).Set* method without a call site also works.
# hooks.checkpointNeeded is never a candidate: native auto-compaction lives there.
HOST_SYMBOL_MARKER = "cortex_pb/cortex_go_proto.(*CheckpointConfig)."
HOST_FALLBACK_SYMBOLS = (
    "google3/third_party/jetski/language_server/jetbox_state_store/jetbox_state_store.forwardChanges",
    "google3/third_party/jetski/language_server/auth_client/authclient.closeListeners",
    "google3/third_party/jetski/cortex/implicit/implicit.recordCortexTrajectory",
    "google3/third_party/jetski/language_server/streaming/streaming.(*CompletionStreamer).Close",
)
HOST_PREFERENCE = (
    "(*CheckpointConfig).SetSessionSummaryPromptOverride",
    "(*CheckpointConfig).SetContextWindow",
    "(*CheckpointConfig).SetCheckpointPromptOverride",
    "(*CheckpointConfig).SetContinuationPromptOverride",
) + HOST_FALLBACK_SYMBOLS
HOST_SPAN = {"x86_64": 0x20 + 46, "arm64": 0x20 + 48}
HOST_NOOP_ENTRY = {
    "x86_64": bytes.fromhex("31c031db31c9c3"),
    "arm64": struct.pack("<4I", 0xD2800000, 0xD2800001, 0xD2800002, 0xD65F03C0),
}
# Debug sections store absolute function VAs, so they are not references.
DATA_SEGMENT_SKIP = ("__DWARF", "__LINKEDIT", "__eh_frame", ".debug", ".zdebug",
                     ".reloc", ".rela", ".rsrc", ".symtab", ".strtab", ".comment", ".note")

DEFAULT_CONTEXT_LIMIT = 512000
HIGH_CONTEXT_LIMIT = 734000
MAX_CONTEXT_LIMIT = 1048576


class BinaryImage:
    def __init__(self, data: bytes):
        self.data = data
        self.fmt = None
        self.arch = None
        self.is_pie = False
        self.segments = []     # (name, va, vsize, raw_ptr, raw_size, is_exec)
        self.sections = {}     # ELF section name -> (va, file_off, size)
        self.rela_ranges = []  # Verified ELF64 SHT_RELA / DT_RELA (file_off, byte_len)
        self._parse()

    def _parse(self):
        if self.data[:2] == b"MZ":
            self.fmt = "PE"
            e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
            if self.data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
                raise ValueError("Invalid PE signature")
            machine, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from("<HHIIIHH", self.data, e_lfanew + 4)
            if machine == 0x8664:
                self.arch = "x86_64"
            elif machine == 0xAA64:
                self.arch = "arm64"
            else:
                raise ValueError(f"Unsupported PE machine: {hex(machine)}")
            opt_off = e_lfanew + 24
            magic = struct.unpack_from("<H", self.data, opt_off)[0]
            if magic != 0x20B:
                raise ValueError(f"Expected PE32+ (0x20b), got {hex(magic)}")
            image_base = struct.unpack_from("<Q", self.data, opt_off + 24)[0]
            sec_off = opt_off + opt_hdr_size
            for i in range(num_sections):
                s = self.data[sec_off + i * 40 : sec_off + (i + 1) * 40]
                name = s[:8].rstrip(b"\x00").decode("ascii", errors="replace")
                vsize, rva, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", s, 8)
                is_exec = bool(chars & 0x20000000) or name == ".text"
                self.segments.append((name, image_base + rva, max(vsize, raw_size), raw_ptr, raw_size, is_exec))
        elif self.data[:4] == b"\x7fELF":
            self.fmt = "ELF"
            if len(self.data) < 64:
                raise ValueError("Truncated ELF64 header")
            ei_class, ei_data = self.data[4], self.data[5]
            if ei_class != 2 or ei_data != 1:
                raise ValueError("Only 64-bit little-endian ELF is supported")
            e_type, e_machine = struct.unpack_from("<HH", self.data, 16)
            self.is_pie = e_type == 3  # ET_DYN
            if e_machine == 0x3E:
                self.arch = "x86_64"
            elif e_machine == 0xB7:
                self.arch = "arm64"
            else:
                raise ValueError(f"Unsupported ELF machine: {hex(e_machine)}")
            e_phoff = struct.unpack_from("<Q", self.data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", self.data, 54)
            if e_phentsize < 56 or e_phoff + e_phentsize * e_phnum > len(self.data):
                raise ValueError("Invalid ELF64 program header table")
            dyn_segments = []
            for i in range(e_phnum):
                ph = self.data[e_phoff + i * e_phentsize : e_phoff + (i + 1) * e_phentsize]
                p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", ph, 0)
                if p_type == 1:  # PT_LOAD
                    if p_filesz > p_memsz or p_offset + p_filesz > len(self.data):
                        raise ValueError("Invalid ELF64 load segment")
                    is_exec = bool(p_flags & 1)
                    self.segments.append((f"LOAD_{i}", p_vaddr, max(p_memsz, p_filesz), p_offset, p_filesz, is_exec))
                elif p_type == 2:  # PT_DYNAMIC
                    if p_offset + p_filesz > len(self.data):
                        raise ValueError("Invalid ELF64 dynamic segment")
                    dyn_segments.append((p_offset, p_filesz))
            # Section headers (optional): locate .rela.dyn on PIE builds, where
            # moduledata and data-segment function pointers are zero in the file
            # and carried by R_*_RELATIVE addends.
            rela_seen = set()
            e_shoff = struct.unpack_from("<Q", self.data, 40)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", self.data, 58)
            if e_shoff and e_shentsize >= 64 and e_shnum > 0 and e_shoff + e_shentsize * e_shnum <= len(self.data):
                str_base = None
                str_end = 0
                if e_shstrndx < e_shnum:
                    str_sh = self.data[e_shoff + e_shstrndx * e_shentsize : e_shoff + (e_shstrndx + 1) * e_shentsize]
                    _, str_type, _, _, str_off, str_size = struct.unpack_from("<IIQQQQ", str_sh, 0)
                    if str_type == 3 and str_off <= len(self.data) and str_size <= len(self.data) - str_off:
                        str_base = str_off
                        str_end = str_off + str_size
                for i in range(e_shnum):
                    sh = self.data[e_shoff + i * e_shentsize : e_shoff + (i + 1) * e_shentsize]
                    name_off, sh_type, _, s_va, s_off, s_size = struct.unpack_from("<IIQQQQ", sh, 0)
                    sh_entsize = struct.unpack_from("<Q", sh, 56)[0]
                    if sh_type == 8 or s_off > len(self.data) or s_size > len(self.data) - s_off:
                        continue
                    name = ""
                    if str_base is not None and name_off < str_end - str_base:
                        end = self.data.find(b"\x00", str_base + name_off, str_end)
                        if end != -1:
                            name = self.data[str_base + name_off : end].decode("ascii", errors="replace")
                            self.sections[name] = (s_va, s_off, s_size)
                    if sh_type == 4 and sh_entsize in (0, 24) and s_size >= 24 and name in (".rela.dyn", ".rela.plt"):
                        span = (s_off, (s_size // 24) * 24)
                        if span not in rela_seen:
                            rela_seen.add(span)
                            self.rela_ranges.append(span)
            # Fallback to PT_DYNAMIC (DT_RELA/DT_RELASZ/DT_RELAENT) when section headers were stripped.
            if not self.rela_ranges and dyn_segments:
                for dyn_off, dyn_size in dyn_segments:
                    dt_rela = None
                    dt_relasz = 0
                    dt_relaent = 0
                    for d_tag, d_val in struct.iter_unpack("<qQ", memoryview(self.data)[dyn_off : dyn_off + (dyn_size // 16) * 16]):
                        if d_tag == 0:
                            break
                        if d_tag == 7:
                            dt_rela = d_val
                        elif d_tag == 8:
                            dt_relasz = d_val
                        elif d_tag == 9:
                            dt_relaent = d_val
                    if dt_rela is not None and dt_relasz >= 24 and dt_relaent == 24:
                        try:
                            rel_off = self.va_to_file(dt_rela)
                        except ValueError:
                            continue
                        if rel_off <= len(self.data) and dt_relasz <= len(self.data) - rel_off:
                            span = (rel_off, (dt_relasz // 24) * 24)
                            if span not in rela_seen:
                                rela_seen.add(span)
                                self.rela_ranges.append(span)
        elif self.data[:4] == bytes.fromhex("cffaedfe"):
            self.fmt = "Mach-O"
            if len(self.data) < 32:
                raise ValueError("Truncated Mach-O header")
            _, cpu, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", self.data)
            if cpu == 0x0100000C:
                self.arch = "arm64"
            elif cpu == 0x01000007:
                self.arch = "x86_64"
            else:
                raise ValueError(f"Unsupported Mach-O CPU: {hex(cpu)} (expected ARM64 0x100000c or x86_64 0x1000007)")
            end = 32 + sizeofcmds
            if end > len(self.data) or ncmds > sizeofcmds // 8:
                raise ValueError("Invalid Mach-O load command table")
            off = 32
            for _ in range(ncmds):
                if off + 8 > end:
                    raise ValueError("Truncated Mach-O load command")
                cmd, size = struct.unpack_from("<II", self.data, off)
                if size < 8 or off + size > end:
                    raise ValueError("Invalid Mach-O load command size")
                if cmd == 0x19:  # LC_SEGMENT_64
                    if size < 72:
                        raise ValueError("Truncated Mach-O segment")
                    _, _, name, va, vsize, raw_ptr, raw_size, _, prot, _, _ = struct.unpack_from(
                        "<II16sQQQQiiII", self.data, off
                    )
                    if raw_ptr + raw_size > len(self.data):
                        raise ValueError("Mach-O segment exceeds file size")
                    self.segments.append((name.rstrip(bytes([0])).decode("ascii", errors="replace"),
                                          va, vsize, raw_ptr, raw_size, bool(prot & 4)))
                off += size
        elif self.data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
            raise ValueError("Universal (fat) Mach-O is not supported; extract a thin slice with lipo -thin")
        else:
            raise ValueError("Unsupported binary format (expected PE, ELF or thin 64-bit Mach-O)")

    def va_to_file(self, va: int) -> int:
        for _, sva, _, raw_ptr, raw_size, _ in self.segments:
            if sva <= va < sva + raw_size:
                return raw_ptr + (va - sva)
        raise ValueError(f"Virtual address {hex(va)} is not mapped to file bytes")


def _bsearch_ftab(data: bytes, ftab_base: int, nfunc: int, target_func_off: int) -> int:
    lo, hi = 0, nfunc - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        foff = struct.unpack_from("<I", data, ftab_base + mid * 8 + 4)[0]
        if foff == target_func_off:
            return mid
        if foff < target_func_off:
            lo = mid + 1
        else:
            hi = mid - 1
    return -1


def _resolve_elf_rela_text_base(img: BinaryImage, total_len: int, exec_ranges: list, pcln_va: int | None):
    """Recover (go_text_va, ambiguous) from ELF R_*_RELATIVE relocation addends."""
    rela_ranges = getattr(img, "rela_ranges", ())
    if getattr(img, "fmt", None) != "ELF" or not rela_ranges:
        return 0, False
    data = img.data
    rel_type = 8 if img.arch == "x86_64" else 1027  # R_X86_64_RELATIVE / R_AARCH64_RELATIVE
    total_rel_bytes = sum(sz for _, sz in rela_ranges)

    # Fast path for multi-megabyte .rela.dyn tables: locate moduledata.pcHeader -> pcln_va
    # entries with C bytes.find, then inspect entries matching the 6-byte r_offset prefix.
    if pcln_va is not None and total_rel_bytes > 65536 and 0 <= pcln_va <= 0xFFFFFFFFFFFFFFFF:
        pcln_rel = struct.pack("<QQ", rel_type, pcln_va)
        pc_slots = []
        for rel_off, rel_size in rela_ranges:
            rel_end = rel_off + rel_size
            pos = rel_off
            while True:
                at = data.find(pcln_rel, pos, rel_end)
                if at == -1:
                    break
                if (at - rel_off) % 24 == 8:
                    pc_slots.append(struct.unpack_from("<Q", data, at - 8)[0])
                pos = at + 1
        if pc_slots:
            prefixes = set()
            for pc_slot in pc_slots:
                prefixes.add(struct.pack("<Q", pc_slot + 8)[2:8])
                prefixes.add(struct.pack("<Q", pc_slot + 264)[2:8])
            if b"\x00" * 6 not in prefixes:
                local_relmap = {}
                for rel_off, rel_size in rela_ranges:
                    rel_end = rel_off + rel_size
                    for prefix in prefixes:
                        pos = rel_off
                        while True:
                            at = data.find(prefix, pos, rel_end)
                            if at == -1:
                                break
                            if (at - rel_off) % 24 == 2:
                                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, at - 2)
                                if (r_info & 0xFFFFFFFF) == rel_type:
                                    local_relmap[r_offset] = r_addend
                            pos = at + 1
                strong_hits = set()
                for pc_slot in pc_slots:
                    for d in range(8, 264, 8):
                        slot = pc_slot + d
                        addend = local_relmap.get(slot)
                        if addend is None or addend <= 0 or not any(lo <= addend < hi for lo, hi in exec_ranges):
                            continue
                        etext = local_relmap.get(slot + 8)
                        if etext is not None and etext - addend == total_len:
                            strong_hits.add(addend)
                if len(strong_hits) > 1:
                    return 0, True
                if len(strong_hits) == 1:
                    return strong_hits.pop(), False

    relmap = {}
    for rel_off, rel_size in rela_ranges:
        for r_offset, r_info, r_addend in struct.iter_unpack("<QQq", memoryview(data)[rel_off : rel_off + rel_size]):
            if (r_info & 0xFFFFFFFF) == rel_type:
                relmap[r_offset] = r_addend
    candidates = []
    for slot, addend in relmap.items():
        if addend <= 0 or not any(lo <= addend < hi for lo, hi in exec_ranges):
            continue
        etext = relmap.get(slot + 8)
        if etext is None or etext - addend != total_len:
            continue
        # moduledata.pcHeader is the first field; the minpc/maxpc (or text/etext)
        # pair sits ~160-176 bytes after it, so a relocation to pclntab precedes it.
        strong = pcln_va is not None and any(relmap.get(slot - d) == pcln_va for d in range(8, 264, 8))
        candidates.append((strong, addend))
    strong_hits = {va for strong, va in candidates if strong}
    if len(strong_hits) > 1:
        return 0, True
    if len(strong_hits) == 1:
        return strong_hits.pop(), False
    weak_hits = {va for _, va in candidates}
    if len(weak_hits) == 1:
        return weak_hits.pop(), False
    return 0, len(weak_hits) > 1


def locate_go_functions(img: BinaryImage):
    magic = b"\xf1\xff\xff\xff\x00\x00\x01\x08" if img.arch == "x86_64" else b"\xf1\xff\xff\xff\x00\x00\x04\x08"
    want_rev = {v: k for k, v in TARGET_FUNCS.items()}
    for k, aliases in TARGET_FUNC_ALIASES.items():
        for alias in aliases:
            want_rev[alias] = k
    data = img.data
    pos = 0
    while True:
        idx = data.find(magic, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx + 72 > len(data):
            continue
        nfunc, nfiles, text_start, funcname_off, cu_off, filetab_off, pctab_off, pcln_off = struct.unpack_from(
            "<8Q", data, idx + 8
        )
        if not (1000 < nfunc < 5000000 and funcname_off < len(data) and pcln_off < len(data)):
            continue
        ftab_base = idx + pcln_off
        names_base = idx + funcname_off
        if ftab_base + (nfunc + 1) * 8 > len(data):
            continue
        names_end = min(len(data), idx + cu_off) if cu_off > funcname_off else len(data)
        first_foff = struct.unpack_from("<I", data, ftab_base + 4)[0]
        last_foff = struct.unpack_from("<I", data, ftab_base + (nfunc - 1) * 8 + 4)[0]
        funcrec_start = ftab_base + first_foff
        funcrec_end = min(len(data), ftab_base + last_foff + 64)

        def lookup_name_off(noff: int, hint: int = funcrec_start):
            needle = struct.pack("<i", noff)
            for start_pos in ((hint, funcrec_start) if hint > funcrec_start else (funcrec_start,)):
                cur = start_pos
                while True:
                    at = data.find(needle, cur, funcrec_end)
                    if at == -1:
                        break
                    i = _bsearch_ftab(data, ftab_base, nfunc, (at - 4) - ftab_base)
                    if i != -1:
                        s_off = struct.unpack_from("<I", data, ftab_base + i * 8)[0]
                        e_off = struct.unpack_from("<I", data, ftab_base + (i + 1) * 8)[0]
                        return (s_off, e_off), at + 4
                    cur = at + 1
            return None, hint

        def lookup_symbol(sym: str):
            at = data.find(b"\x00" + sym.encode() + b"\x00", names_base - 1, names_end)
            if at == -1 and data.startswith(sym.encode() + b"\x00", names_base):
                at = names_base - 1
            if at == -1:
                return None
            bounds, _ = lookup_name_off((at + 1) - names_base)
            return bounds

        found = {}
        extra_found = {}
        ambiguous = {}
        for k, primary_sym in TARGET_FUNCS.items():
            candidates = (primary_sym,) + TARGET_FUNC_ALIASES.get(k, ())
            matches = []
            for sym in candidates:
                bounds = lookup_symbol(sym)
                if bounds is not None:
                    matches.append((sym, bounds))
            if k == "convertSkillPath":
                if matches:
                    extra_entries = {}
                    conflict = False
                    for extra_sym, extra_bounds in matches[1:]:
                        extra_key = extra_sym.rsplit(".", 1)[-1]
                        if extra_key in TARGET_FUNCS or extra_key in extra_entries:
                            conflict = True
                            break
                        extra_entries[extra_key] = (extra_sym, extra_bounds)
                    if conflict:
                        ambiguous[k] = [s for s, _ in matches]
                    else:
                        found[k] = matches[0]
                        extra_found.update(extra_entries)
            elif len(matches) == 1:
                found[k] = matches[0]
            elif len(matches) > 1:
                ambiguous[k] = [s for s, _ in matches]
        if ambiguous and len(found) + len(ambiguous) == len(TARGET_FUNCS):
            raise RuntimeError(f"Ambiguous Go symbols in pclntab: {ambiguous}")

        hosts = {}
        if len(found) == len(TARGET_FUNCS):
            marker = HOST_SYMBOL_MARKER.encode()
            m_pos = names_base
            rec_hint = funcrec_start
            while True:
                at = data.find(marker, m_pos, names_end)
                if at == -1:
                    break
                s_start = data.rfind(b"\x00", names_base - 1, at)
                s_start = names_base if s_start == -1 else s_start + 1
                s_end = data.find(b"\x00", at, names_end)
                if s_end == -1:
                    break
                name = data[s_start:s_end].decode("utf-8", errors="replace")
                if name not in want_rev:
                    bounds, rec_hint = lookup_name_off(s_start - names_base, rec_hint)
                    if bounds is not None:
                        hosts[name] = bounds
                m_pos = s_end + 1
            for fb_sym in HOST_FALLBACK_SYMBOLS:
                bounds = lookup_symbol(fb_sym)
                if bounds is not None:
                    hosts[fb_sym] = bounds
        if len(found) == len(TARGET_FUNCS):
            go_text_va = text_start
            if go_text_va == 0:
                total_len = struct.unpack_from("<I", data, ftab_base + nfunc * 8)[0]
                exec_ranges = [(sva, sva + svsize) for _, sva, svsize, _, _, is_exec in img.segments if is_exec]
                pcln_va = next((sva + (idx - raw_ptr) for _, sva, _, raw_ptr, raw_size, _ in img.segments
                                if raw_ptr <= idx < raw_ptr + raw_size), None)
                if pcln_va is not None:
                    needle = struct.pack("<Q", pcln_va)
                    for _, _, _, raw_ptr, raw_size, is_exec in img.segments:
                        if is_exec or raw_size < 256:
                            continue
                        s_pos = raw_ptr
                        while True:
                            at = data.find(needle, s_pos, raw_ptr + raw_size - 240)
                            if at == -1:
                                break
                            for m_off in range(at + 8, at + 240, 8):
                                minpc, maxpc = struct.unpack_from("<QQ", data, m_off)
                                if minpc > 0 and maxpc - minpc == total_len and any(lo <= minpc < hi for lo, hi in exec_ranges):
                                    go_text_va = minpc
                                    break
                            if go_text_va != 0:
                                break
                            s_pos = at + 1
                        if go_text_va != 0:
                            break
                ambiguous_reloc = False
                if go_text_va == 0:
                    go_text_va, ambiguous_reloc = _resolve_elf_rela_text_base(img, total_len, exec_ranges, pcln_va)
                # Unverified raw (minpc, maxpc) fallback is only safe on non-PIE builds:
                # on PIE ELF (ET_DYN), LOAD_0 starts at vaddr 0 and moduledata slots are
                # relocated rather than stored in raw bytes.
                if go_text_va == 0 and not ambiguous_reloc and not getattr(img, "is_pie", False):
                    for _, _, _, raw_ptr, raw_size, is_exec in img.segments:
                        if is_exec:
                            continue
                        for off in range(raw_ptr, raw_ptr + raw_size - 16, 8):
                            minpc, maxpc = struct.unpack_from("<QQ", data, off)
                            if minpc > 0 and maxpc - minpc == total_len and any(lo <= minpc < hi for lo, hi in exec_ranges):
                                go_text_va = minpc
                                break
                        if go_text_va != 0:
                            break
            if go_text_va == 0:
                raise RuntimeError("Found pclntab but could not resolve Go text base VA from moduledata")
            funcs = {}
            for k, (sym, (s_off, e_off)) in found.items():
                funcs[k] = describe_function(img, go_text_va, sym, s_off, e_off)
            for k, (sym, (s_off, e_off)) in extra_found.items():
                funcs[k] = describe_function(img, go_text_va, sym, s_off, e_off)
            return idx, go_text_va, funcs, hosts
    raise RuntimeError(f"Could not locate the {len(TARGET_FUNCS)} required Go functions in pclntab")


def describe_function(img: BinaryImage, go_text_va: int, symbol: str, pc_start: int, pc_end: int):
    va_s = go_text_va + pc_start
    foff_s = img.va_to_file(va_s)
    return {
        "symbol": symbol,
        "pc_start": pc_start,
        "pc_end": pc_end,
        "va_start": va_s,
        "va_end": go_text_va + pc_end,
        "file_start": foff_s,
        "file_end": foff_s + (pc_end - pc_start),
    }


def order_host_candidates(hosts: dict):
    """Preferred symbols first, then the smallest remaining bodies, for a stable choice."""
    ordered = []
    for suffix in HOST_PREFERENCE:
        ordered.extend(sorted(n for n in hosts if n.endswith(suffix) and n not in ordered))
    ordered.extend(sorted((n for n in hosts if n not in ordered),
                          key=lambda n: (hosts[n][1] - hosts[n][0], n)))
    return ordered


def go_text_bounds(img: BinaryImage, go_text_va: int):
    """File range and VA delta of the executable segment holding the Go text."""
    for _, sva, svsize, raw_ptr, raw_size, is_exec in img.segments:
        if is_exec and sva <= go_text_va < sva + svsize:
            return raw_ptr, raw_ptr + raw_size, sva - raw_ptr
    raise RuntimeError("Go text is not inside an executable segment")


def maybe_sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return value - (sign << 1) if value & sign else value


def collect_text_references(img: BinaryImage, go_text_va: int, wanted):
    """Map each wanted VA to the instructions that branch to it, direct only."""
    if not wanted:
        return {}
    lo, hi, delta = go_text_bounds(img, go_text_va)
    data = img.data
    sites = {}

    def note(target, site):
        if target in wanted:
            sites.setdefault(target, []).append(site)

    if img.arch == "x86_64":
        # CALL rel32, JMP rel32 and JMP rel8: a tail call leaves no other trace.
        for opcode, length, fmt in ((b"\xe8", 5, "<i"), (b"\xe9", 5, "<i"), (b"\xeb", 2, "<b")):
            pos = lo
            while True:
                pos = data.find(opcode, pos, hi - length)
                if pos < 0:
                    break
                note(pos + delta + length + struct.unpack_from(fmt, data, pos + 1)[0], pos + delta)
                pos += 1
        return sites
    # Decode only words whose top byte can start B, BL, B.cond, CBZ/CBNZ or
    # TBZ/TBNZ. The immediate reaches into the top byte, so both directions of
    # 0x14/0x94 are listed: 0x17fffff0 is a backward B, not a different opcode.
    span = (hi - lo) // 4 * 4
    msb = bytes(memoryview(data)[lo : lo + span][3::4])
    for match in re.finditer(rb"[\x14-\x17\x34-\x37\x54\x94-\x97\xb4-\xb7]", msb):
        offset = lo + match.start() * 4
        word, site = struct.unpack_from("<I", data, offset)[0], offset + delta
        if word & 0x7C000000 == 0x14000000:                     # B / BL
            note(site + maybe_sign_extend(word & 0x03FFFFFF, 26) * 4, site)
        elif word & 0xFF000010 == 0x54000000:                   # B.cond
            note(site + maybe_sign_extend((word >> 5) & 0x7FFFF, 19) * 4, site)
        elif word & 0x7E000000 == 0x34000000:                   # CBZ / CBNZ
            note(site + maybe_sign_extend((word >> 5) & 0x7FFFF, 19) * 4, site)
        elif word & 0x7E000000 == 0x36000000:                   # TBZ / TBNZ
            note(site + maybe_sign_extend((word >> 5) & 0x3FFF, 14) * 4, site)
    return sites


def stored_address_present(img: BinaryImage, func_va: int):
    """True if any data word or ELF R_*_RELATIVE addend holds this VA: funcval, itab or table entry."""
    rela_ranges = tuple(getattr(img, "rela_ranges", ()))
    if getattr(img, "fmt", None) == "ELF" and rela_ranges and 0 <= func_va <= 0xFFFFFFFFFFFFFFFF:
        rel_type = 8 if img.arch == "x86_64" else 1027
        rel_needle = struct.pack("<QQ", rel_type, func_va)
        for rel_off, rel_size in rela_ranges:
            rel_end = rel_off + rel_size
            pos = rel_off
            while True:
                at = img.data.find(rel_needle, pos, rel_end)
                if at == -1:
                    break
                if (at - rel_off) % 24 == 8:
                    return True
                pos = at + 1
    needle = struct.pack("<Q", func_va)
    for name, _, _, raw_ptr, raw_size, _ in img.segments:
        # Executable segments still hold constants and pointers, so only debug
        # and relocation metadata are excluded.
        if not raw_size or name.startswith(DATA_SEGMENT_SKIP):
            continue
        seg_end = raw_ptr + raw_size
        pos = raw_ptr
        while pos < seg_end:
            at = img.data.find(needle, pos, seg_end)
            if at == -1:
                break
            hit_rel_end = next(
                (rel_off + rel_size for rel_off, rel_size in rela_ranges
                 if at + 8 > rel_off and at < rel_off + rel_size),
                None,
            )
            if hit_rel_end is None:
                return True
            pos = hit_rel_end
    return False


def externally_referenced(func, sites):
    """References from outside the body count; a tail jump inside it does not."""
    return any(not (func["va_start"] <= site < func["va_end"]) for site in sites)


def entry_has_nop_fill(arch: str, span: bytes) -> bool:
    """NOPs inside the patched entry bytes mean the prologue was rewritten."""
    if arch == "arm64":
        return any(word == 0xD503201F
                   for (word,) in struct.iter_unpack("<I", span[: len(span) // 4 * 4]))
    return span.count(b"\x90") >= 2


def choose_trampoline_host(img: BinaryImage, funcs: dict, hosts: dict, go_text_va: int):
    """Pick a body nothing reaches.

    Returns the function and whether a higher-priority candidate was rejected by
    its prologue alone. That case is ambiguous: either the prologue was edited or
    the build emits nosplit setters, and only the caller may decide.
    """
    if not hosts:
        raise RuntimeError("No (*CheckpointConfig) method is available to host the trampoline")
    required = {f["symbol"] for f in funcs.values()}
    candidates = [n for n in order_host_candidates(hosts) if n not in required]
    records = {n: describe_function(img, go_text_va, n, *hosts[n]) for n in candidates}
    noop = HOST_NOOP_ENTRY[img.arch]
    # Fast path for an already-patched binary: if a candidate already carries
    # the exact patched noop entry and is large enough, return it without a
    # 75 MB full-text reference scan.
    for name in candidates:
        func = records[name]
        if (func["file_end"] - func["file_start"] >= HOST_SPAN[img.arch]
                and img.data[func["file_start"] : func["file_start"] + len(noop)] == noop):
            return func, False
    references = collect_text_references(img, go_text_va, {r["va_start"] for r in records.values()})
    rejected = []
    first_unclean = None
    for name in candidates:
        func = records[name]
        size = func["file_end"] - func["file_start"]
        if size < HOST_SPAN[img.arch]:
            rejected.append(f"{name}: {size} bytes")
            continue
        if externally_referenced(func, references.get(func["va_start"], ())):
            rejected.append(f"{name}: branched to")
            continue
        if stored_address_present(img, func["va_start"]):
            rejected.append(f"{name}: address stored")
            continue
        span = img.data[func["file_start"] : func["file_start"] + len(noop)]
        if valid_checkpoint_entry(img, func) and not entry_has_nop_fill(img.arch, span):
            # Switching hosts to dodge an edited prologue would hide the edit.
            return func, first_unclean is not None
        if first_unclean is None:
            first_unclean = func
    if first_unclean is not None:
        # Unrecognised prologue: usable only with recorded evidence.
        return first_unclean, True
    raise RuntimeError(
        "No unreferenced (*CheckpointConfig) method can host the trampoline ("
        + ("; ".join(rejected[:4]) or "none present") + ")")


def _find_skill_limit_site(funcs: dict, fbytes, pat_before: bytes, pat_after: bytes, step: int, desc: str):
    skill_keys = ["convertSkillPath"]
    for alias in TARGET_FUNC_ALIASES.get("convertSkillPath", ()):
        alias_key = alias.rsplit(".", 1)[-1]
        if alias_key not in skill_keys:
            skill_keys.append(alias_key)
    skill_candidates = []
    seen_skill_syms = set()
    for sk in skill_keys:
        if sk in funcs and funcs[sk]["symbol"] not in seen_skill_syms:
            seen_skill_syms.add(funcs[sk]["symbol"])
            skill_candidates.append(sk)
    pat_len = len(pat_before)
    skill_matches = []
    for sk in skill_candidates:
        fb = fbytes(sk)
        for rel in range(0, len(fb) - (pat_len - 1), step):
            if fb[rel : rel + pat_len] in (pat_before, pat_after):
                skill_matches.append((sk, rel))
    if len(skill_matches) != 1:
        searched = "/".join(funcs[sk]["symbol"].rsplit(".", 1)[-1] for sk in skill_candidates) or "skill parser"
        raise RuntimeError(f"Expected 1 occurrence of {desc} in {searched}, found {len(skill_matches)}")
    sk, rel = skill_matches[0]
    f_skill = funcs[sk]
    return (
        f_skill["symbol"].rsplit(".", 1)[-1],
        f_skill["va_start"] + rel,
        f_skill["file_start"] + rel,
        pat_before,
        pat_after,
    )


def build_x86_64_plan(img: BinaryImage, funcs: dict, context_limit=DEFAULT_CONTEXT_LIMIT):
    data = img.data

    def fbytes(k):
        f = funcs[k]
        return data[f["file_start"] : f["file_end"]]

    # 1. Extract struct field offsets from getters
    b_planner = fbytes("GetPlannerConfig")
    if b_planner[:7] != b"\x48\x85\xc0\x74\x05\x48\x8b" or b_planner[7] != 0x40 or b_planner[9] != 0xC3:
        raise RuntimeError(f"Unexpected GetPlannerConfig bytes: {b_planner[:12].hex()}")
    planner_off = b_planner[8]

    b_model = fbytes("GetPlanModel")
    if b_model[:6] != b"\x48\x85\xc0\x74\x04\x8b" or b_model[6] != 0x40 or b_model[8] != 0xC3:
        raise RuntimeError(f"Unexpected GetPlanModel bytes: {b_model[:12].hex()}")
    plan_model_off = b_model[7]

    b_limit = fbytes("GetMaxTokenLimit")
    if b_limit[:6] != b"\x48\x85\xc0\x74\x04\x8b" or b_limit[6] != 0x40 or b_limit[8] != 0xC3:
        raise RuntimeError(f"Unexpected GetMaxTokenLimit bytes: {b_limit[:12].hex()}")
    max_limit_off = b_limit[7]

    # 2. Locate final merge exit in applyFeatureProviderCheckpointOverrideConfig
    b_apply = fbytes("applyOverride")
    f_apply = funcs["applyOverride"]
    tail_idx = b_apply.find(b"\x31\xc9\xc9\xc3")
    if tail_idx < 9 or b_apply.find(b"\x31\xc9\xc9\xc3", tail_idx + 1) != -1:
        raise RuntimeError("Could not uniquely locate epilogue (31 c9 c9 c3) in applyFeatureProviderCheckpointOverrideConfig")

    f_chk = funcs["trampolineHost"]
    if f_chk["file_end"] - f_chk["file_start"] < HOST_SPAN[img.arch]:
        raise RuntimeError(f"{f_chk['symbol']} is too small to host the trampoline")
    chk_va = f_chk["va_start"]
    chk_foff = f_chk["file_start"]
    tramp_va = chk_va + 0x20
    tramp_foff = chk_foff + 0x20

    # Supported compiler layouts for the final checkpoint store before epilogue:
    # - layout A (<=1.4.12 / language_server): mov [rax + off], rcx; xor ebx, ebx (6 bytes at tail_idx - 6)
    #   where rax = config, rcx = checkpoint
    # - layout B (1.5.0+ agy): mov [rdx + off], rax; mov rax, rdx; xor ebx, ebx (9 bytes at tail_idx - 9)
    #   where rdx = config, rax = checkpoint (copied rdx->rax right after store)
    exit_rel_a = tail_idx - 6
    exit_cur_a = b_apply[exit_rel_a : exit_rel_a + 6]
    exit_rel_b = tail_idx - 9
    exit_cur_b = b_apply[exit_rel_b : exit_rel_b + 9]
    tramp_done = data[tramp_foff + 35 : tramp_foff + 41]

    if exit_cur_a[:3] == b"\x48\x89\x48" and exit_cur_a[4:6] == b"\x31\xdb":
        exit_layout = "rax_rcx"
        checkpoint_off = exit_cur_a[3]
        exit_rel = exit_rel_a
    elif exit_cur_b[:3] == b"\x48\x89\x42" and exit_cur_b[4:9] == b"\x48\x89\xd0\x31\xdb":
        exit_layout = "rdx_rax"
        checkpoint_off = exit_cur_b[3]
        exit_rel = exit_rel_b
    elif tramp_done[:3] == b"\x48\x89\x48" and tramp_done[4:6] == b"\x31\xdb" and exit_cur_a[0] == 0xE9 and exit_cur_a[5] == 0x90:
        exit_layout = "rax_rcx"
        checkpoint_off = tramp_done[3]
        exit_rel = exit_rel_a
    elif tramp_done[:3] == b"\x48\x89\x42" and tramp_done[4:6] == b"\x31\xdb" and exit_cur_b[0] == 0xE9 and exit_cur_b[5:9] == b"\x90\x48\x89\xd0":
        exit_layout = "rdx_rax"
        checkpoint_off = tramp_done[3]
        exit_rel = exit_rel_b
    else:
        raise RuntimeError(f"Unrecognized instruction sequence at applyOverride exit: {exit_cur_b.hex()}")

    exit_va = f_apply["va_start"] + exit_rel
    exit_foff = f_apply["file_start"] + exit_rel
    jmp_to_tramp_rel = tramp_va - (exit_va + 5)
    if not (-0x80000000 <= jmp_to_tramp_rel <= 0x7FFFFFFF):
        raise RuntimeError("Trampoline is out of 32-bit relative jump range")
    jmp_back_rel = (exit_va + 6) - (tramp_va + 46)
    if exit_layout == "rax_rcx":
        exit_before = bytes([0x48, 0x89, 0x48, checkpoint_off, 0x31, 0xDB])
        exit_after = b"\xe9" + struct.pack("<i", jmp_to_tramp_rel) + b"\x90"
        test_checkpoint = b"\x48\x85\xc9"                  # test rcx, rcx
        set_limit = bytes([0xC7, 0x41, max_limit_off])      # mov dword ptr [rcx + max_limit_off], imm32
        store_checkpoint = exit_before[:4]
    else:
        exit_before = bytes([0x48, 0x89, 0x42, checkpoint_off, 0x48, 0x89, 0xD0, 0x31, 0xDB])
        exit_after = b"\xe9" + struct.pack("<i", jmp_to_tramp_rel) + b"\x90\x48\x89\xd0"
        test_checkpoint = b"\x48\x85\xc0"                  # test rax, rax
        set_limit = bytes([0xC7, 0x40, max_limit_off])      # mov dword ptr [rax + max_limit_off], imm32
        store_checkpoint = exit_before[:4]
    # Keep the immediate and checkpoint store at the offsets used to identify older patches.
    tramp_after = (
        test_checkpoint
        + b"\x74\x1e"                                      # je .done (offset 35)
        + b"\xeb\x15"                                      # jmp .write (offset 28)
        + b"\x90" * 21
        + set_limit + struct.pack("<I", context_limit)     # .write
        + store_checkpoint                                 # .done
        + b"\x31\xdb"                                      # xor ebx, ebx
        + b"\xe9" + struct.pack("<i", jmp_back_rel)        # jmp (exit_va + 6)
    )
    assert len(tramp_after) == 46
    chk_entry_after = b"\x31\xc0\x31\xdb\x31\xc9\xc3"

    # 3. Single-file rule/skill limit: 24000 -> 1048576
    rule_sites = []
    pat_before = b"\xb9\xc0\x5d\x00\x00"
    pat_after = b"\xb9\x00\x00\x10\x00"
    for k in ("readGlobalRules", "parseRuleFile"):
        fb = fbytes(k)
        f_info = funcs[k]
        idxs = [i for i in range(len(fb) - 4) if fb[i : i + 5] in (pat_before, pat_after)]
        if len(idxs) != 1:
            raise RuntimeError(f"Expected 1 occurrence of 24000/1048576 mov ecx in {k}, found {len(idxs)}")
        rel = idxs[0]
        rule_sites.append((k, f_info["va_start"] + rel, f_info["file_start"] + rel, pat_before, pat_after))

    rule_sites.append(_find_skill_limit_site(funcs, fbytes, pat_before, pat_after, 1, "24000/1048576 mov ecx"))

    # 4. Aggregate token budgets: 20000 -> 131072
    fb_trunc = fbytes("computeTruncated")
    f_trunc = funcs["computeTruncated"]
    trunc_label = f_trunc["symbol"].rsplit(".", 1)[-1]
    r9_zero_before = b"\x41\xb9\x00\x00\x00\x00"
    r9_def_before = b"\x41\xb9\x20\x4e\x00\x00"
    r9_after = b"\x41\xb9\x00\x00\x02\x00"
    edx_zero_before = b"\x31\xd2\xeb\x05\xba\x20\x4e\x00\x00"
    edx_after = b"\xba\x00\x00\x02\x00\x66\x0f\x1f\x00"

    r9_pair_idxs = [
        i for i in range(len(fb_trunc) - 17)
        if fb_trunc[i : i + 6] in (r9_zero_before, r9_after)
        and fb_trunc[i + 6 : i + 11] == b"\xeb\x09\x48\x85\xd2"
        and fb_trunc[i + 11 : i + 17] in (r9_def_before, r9_after)
    ]
    edx_idxs = [
        i for i in range(len(fb_trunc) - 9)
        if fb_trunc[i : i + 9] in (edx_zero_before, edx_after)
    ]
    if len(r9_pair_idxs) != 1 or len(edx_idxs) != 1:
        raise RuntimeError(f"Could not find 0x4e20 default assignments in {trunc_label}")
    r9_rel = r9_pair_idxs[0]
    idx_r9 = r9_rel + 11
    edx_rel = edx_idxs[0]
    idx_edx = edx_rel + 4

    store_r9_disp32 = fb_trunc.find(b"\x44\x89\x8c\x24", idx_r9, idx_r9 + 128)
    store_edx_disp32 = fb_trunc.find(b"\x89\x94\x24", idx_edx, idx_edx + 64)
    store_r9_disp8 = fb_trunc.find(b"\x44\x89\x4c\x24", idx_r9, idx_r9 + 128)
    store_edx_disp8 = fb_trunc.find(b"\x89\x54\x24", idx_edx, idx_edx + 64)
    if store_r9_disp32 != -1 and store_edx_disp32 != -1:
        disp_a = fb_trunc[store_r9_disp32 + 4 : store_r9_disp32 + 8]
        disp_b = fb_trunc[store_edx_disp32 + 3 : store_edx_disp32 + 7]
        budget1_before = b"\x8b\x9c\x24" + disp_b
        budget1_after = b"\xbb\x00\x00\x02\x00\x66\x90"
        budget2_before = b"\x8b\x84\x24" + disp_a
        budget2_after = b"\xb8\x00\x00\x02\x00\x66\x90"
        call_matches = []
        for mid in (b"\x48\x89\xc1", b"\x48\x89\xc1\x31\xff"):
            mid_len = len(mid)
            for i in range(len(fb_trunc) - (18 + mid_len)):
                if (fb_trunc[i : i + 7] in (budget1_before, budget1_after)
                        and fb_trunc[i + 7 : i + 7 + mid_len] == mid
                        and fb_trunc[i + 7 + mid_len : i + 14 + mid_len] in (budget2_before, budget2_after)
                        and fb_trunc[i + 14 + mid_len] == 0xE8):
                    call_matches.append((i, i + 7 + mid_len))
        if len(call_matches) != 1:
            raise RuntimeError(f"Expected 1 budget call-site match in {trunc_label}, found {len(call_matches)}")
        c_rel, b2_rel = call_matches[0]
        budget_sites = [
            ("customizations_budget", "customizations token budget -> 131072", c_rel, budget1_before, budget1_after),
            ("rules_budget", "rules token budget -> 131072", b2_rel, budget2_before, budget2_after),
        ]
    elif store_r9_disp8 != -1 and store_edx_disp8 != -1:
        # In 1.5.0+, the stack slots use disp8 (4-byte movs before the call), so a 5-byte mov reg, 0x20000
        # cannot fit in-place at the call site; instead, patch the two 0/20000 immediate loads into r9d and edx.
        budget_sites = [
            ("rules_budget_zero", "rules token budget (zero fallback) -> 131072", r9_rel, r9_zero_before, r9_after),
            ("rules_budget_default", "rules token budget (default 20000) -> 131072", idx_r9, r9_def_before, r9_after),
            ("customizations_budget", "customizations token budget -> 131072", edx_rel, edx_zero_before, edx_after),
        ]
    else:
        raise RuntimeError("Could not find stack slot stores for rules/customizations budgets")

    changes = [
        {
            "name": "applyOverride_exit",
            "purpose": f"applyFeatureProviderCheckpointOverrideConfig: jump to {context_limit} token context trampoline",
            "va": hex(exit_va),
            "offset": hex(exit_foff),
            "before": exit_before.hex(),
            "after": exit_after.hex(),
            "fixed_before": True,
        },
        {
            "name": "trampolineHost_entry",
            "purpose": f"{f_chk['symbol']}: no-op return at entry",
            "va": hex(chk_va),
            "offset": hex(chk_foff),
            "before": data[chk_foff : chk_foff + len(chk_entry_after)].hex(),
            "after": chk_entry_after.hex(),
            "fixed_before": False,
        },
        {
            "name": "trampolineHost_trampoline",
            "purpose": f"{f_chk['symbol']}+0x20: set merged checkpoint max_token_limit={context_limit}",
            "va": hex(tramp_va),
            "offset": hex(tramp_foff),
            "before": data[tramp_foff : tramp_foff + len(tramp_after)].hex(),
            "after": tramp_after.hex(),
            "fixed_before": False,
        },
    ]
    for k, va, foff, b_bef, b_aft in rule_sites:
        changes.append({
            "name": f"{k}_limit",
            "purpose": f"{k}: per-file byte limit 24000 -> 1048576",
            "va": hex(va),
            "offset": hex(foff),
            "before": b_bef.hex(),
            "after": b_aft.hex(),
            "fixed_before": True,
        })
    for b_name, b_desc, b_rel, b_bef, b_aft in budget_sites:
        changes.append({
            "name": b_name,
            "purpose": f"{trunc_label}: {b_desc}",
            "va": hex(f_trunc["va_start"] + b_rel),
            "offset": hex(f_trunc["file_start"] + b_rel),
            "before": b_bef.hex(),
            "after": b_aft.hex(),
            "fixed_before": True,
        })
    return {
        "field_offsets": {
            "planner": planner_off,
            "plan_model": plan_model_off,
            "max_token_limit": max_limit_off,
            "checkpoint": checkpoint_off,
        },
        "changes": changes,
    }


def build_arm64_plan(img: BinaryImage, funcs: dict, context_limit=DEFAULT_CONTEXT_LIMIT):
    data = img.data

    def fbytes(k):
        f = funcs[k]
        return data[f["file_start"] : f["file_end"]]

    def find_ldr_imm(fb: bytes, mask: int, op: int, scale: int, name: str) -> int:
        for off in range(0, len(fb) - 3, 4):
            insn = struct.unpack_from("<I", fb, off)[0]
            if (insn & mask) == op:
                return ((insn >> 10) & 0xFFF) * scale
        raise RuntimeError(f"Could not decode field offset from {name}")

    planner_off = find_ldr_imm(fbytes("GetPlannerConfig"), 0xFFC003FF, 0xF9400000, 8, "GetPlannerConfig")
    # Go may sign-extend enum getters with LDRSW rather than LDR W.
    model_bytes = fbytes("GetPlanModel")
    try:
        plan_model_off = find_ldr_imm(model_bytes, 0xFFC003FF, 0xB9400000, 4, "GetPlanModel")
    except RuntimeError:
        plan_model_off = find_ldr_imm(model_bytes, 0xFFC003FF, 0xB9800000, 4, "GetPlanModel")
    max_limit_off = find_ldr_imm(fbytes("GetMaxTokenLimit"), 0xFFC003FF, 0xB9400000, 4, "GetMaxTokenLimit")

    b_apply = fbytes("applyOverride")
    f_apply = funcs["applyOverride"]
    f_chk = funcs["trampolineHost"]
    if f_chk["file_end"] - f_chk["file_start"] < HOST_SPAN[img.arch]:
        raise RuntimeError(f"{f_chk['symbol']} is too small to host the trampoline")
    chk_va = f_chk["va_start"]
    chk_foff = f_chk["file_start"]
    tramp_va = chk_va + 0x20
    tramp_foff = chk_foff + 0x20

    exit_candidates = []
    checkpoint_off = 16
    # Supported compiler layouts: (config pointer, checkpoint pointer, scratch).
    layouts = ((0, 1, 3), (3, 0, 4))
    for off in range(0, len(b_apply) - 3, 4):
        insn = struct.unpack_from("<I", b_apply, off)[0]
        va = f_apply["va_start"] + off
        b_to_tramp = 0x14000000 | (((tramp_va - va) >> 2) & 0x03FFFFFF)
        for config, checkpoint, scratch in layouts:
            store = 0xF9000000 | ((checkpoint_off // 8) << 10) | (config << 5) | checkpoint
            # 1.5.0 returns the config in x0 after storing x0 into [x3].
            suffix = ([0xAA0303E0] if config == 3 else []) + [0xAA1F03E1, 0xAA1F03E2]
            expected_tail = struct.pack(f"<{len(suffix)}I", *suffix)
            if (insn in (store, b_to_tramp) and
                    b_apply[off + 4:off + 4 + len(expected_tail)] == expected_tail):
                exit_candidates.append((off, config, checkpoint, scratch, store))
    if len(exit_candidates) != 1:
        raise RuntimeError(f"Expected 1 exit store in ARM64 applyOverride, found {len(exit_candidates)}")
    exit_rel, _, checkpoint, scratch, checkpoint_store = exit_candidates[0]
    exit_va = f_apply["va_start"] + exit_rel
    exit_foff = f_apply["file_start"] + exit_rel

    word_diff = (tramp_va - exit_va) >> 2
    if not (-0x2000000 <= word_diff <= 0x1FFFFFF):
        raise RuntimeError("ARM64 trampoline out of 26-bit B range")

    exit_before = struct.pack("<I", checkpoint_store)
    exit_after = struct.pack("<I", 0x14000000 | (word_diff & 0x03FFFFFF))

    chk_entry_after = struct.pack("<4I", 0xD2800000, 0xD2800001, 0xD2800002, 0xD65F03C0)
    tramp_insns = [
        0xB4000140 | checkpoint,                              # cbz checkpoint, .done
        0x14000006,                                           # b .write (word 7)
        *([0xD503201F] * 5),                                  # keep the budget immediate at its existing offset
        0x52800000 | ((context_limit & 0xFFFF) << 5) | scratch,          # movz scratch, low 16 bits
        0x72A00000 | (((context_limit >> 16) & 0xFFFF) << 5) | scratch,  # movk scratch, high 16 bits
        0xB9000000 | ((max_limit_off // 4) << 10) | (checkpoint << 5) | scratch,
        checkpoint_store,                                    # original store
        0x14000000 | ((((exit_va + 4) - (tramp_va + 44)) >> 2) & 0x03FFFFFF),
    ]
    tramp_after = struct.pack(f"<{len(tramp_insns)}I", *tramp_insns)

    rule_sites = []
    pat_before = struct.pack("<I", 0xD28BB802)
    pat_after = struct.pack("<I", 0xD2A00202)
    for k in ("readGlobalRules", "parseRuleFile"):
        fb = fbytes(k)
        f_info = funcs[k]
        idxs = [i for i in range(0, len(fb) - 3, 4) if fb[i : i + 4] in (pat_before, pat_after)]
        if len(idxs) != 1:
            raise RuntimeError(f"Expected 1 occurrence of mov x2, #24000 in {k}, found {len(idxs)}")
        rel = idxs[0]
        rule_sites.append((k, f_info["va_start"] + rel, f_info["file_start"] + rel, pat_before, pat_after))

    rule_sites.append(_find_skill_limit_site(funcs, fbytes, pat_before, pat_after, 4, "mov x2, #24000"))

    fb_trunc = fbytes("computeTruncated")
    f_trunc = funcs["computeTruncated"]
    trunc_label = f_trunc["symbol"].rsplit(".", 1)[-1]
    budget_sites = []
    for off in range(0x10, len(fb_trunc) - 3, 4):
        insn = struct.unpack_from("<I", fb_trunc, off)[0]
        prev_insn = struct.unpack_from("<I", fb_trunc, off - 0x10)[0]
        for rd in range(31):
            mov_20000 = 0xD289C400 | rd
            mov_131072 = 0xD2A00040 | rd
            ldrsw_rd = 0xB9800000 | (rd << 5) | rd
            if (insn == mov_20000 and prev_insn == ldrsw_rd) or (insn == mov_131072 and prev_insn == mov_131072):
                budget_sites.append((off - 0x10, struct.pack("<I", ldrsw_rd), struct.pack("<I", mov_131072), f"reg_x{rd}_cfg"))
                budget_sites.append((off, struct.pack("<I", mov_20000), struct.pack("<I", mov_131072), f"reg_x{rd}_def"))
    if len(budget_sites) != 4:
        raise RuntimeError(f"Expected 4 budget sites in ARM64 {trunc_label}, found {len(budget_sites)}")

    changes = [
        {
            "name": "applyOverride_exit",
            "purpose": f"applyFeatureProviderCheckpointOverrideConfig: branch to {context_limit} token context trampoline",
            "va": hex(exit_va),
            "offset": hex(exit_foff),
            "before": exit_before.hex(),
            "after": exit_after.hex(),
            "fixed_before": True,
        },
        {
            "name": "trampolineHost_entry",
            "purpose": f"{f_chk['symbol']}: no-op return at entry",
            "va": hex(chk_va),
            "offset": hex(chk_foff),
            "before": data[chk_foff : chk_foff + len(chk_entry_after)].hex(),
            "after": chk_entry_after.hex(),
            "fixed_before": False,
        },
        {
            "name": "trampolineHost_trampoline",
            "purpose": f"{f_chk['symbol']}+0x20: set merged checkpoint max_token_limit={context_limit}",
            "va": hex(tramp_va),
            "offset": hex(tramp_foff),
            "before": data[tramp_foff : tramp_foff + len(tramp_after)].hex(),
            "after": tramp_after.hex(),
            "fixed_before": False,
        },
    ]
    for k, va, foff, b_bef, b_aft in rule_sites:
        changes.append({
            "name": f"{k}_limit",
            "purpose": f"{k}: per-file byte limit 24000 -> 1048576",
            "va": hex(va),
            "offset": hex(foff),
            "before": b_bef.hex(),
            "after": b_aft.hex(),
            "fixed_before": True,
        })
    for rel, b_bef, b_aft, tag in budget_sites:
        changes.append({
            "name": f"budget_{tag}",
            "purpose": f"{trunc_label} ({tag}): token budget -> 131072",
            "va": hex(f_trunc["va_start"] + rel),
            "offset": hex(f_trunc["file_start"] + rel),
            "before": b_bef.hex(),
            "after": b_aft.hex(),
            "fixed_before": True,
        })
    return {
        "field_offsets": {
            "planner": planner_off,
            "plan_model": plan_model_off,
            "max_token_limit": max_limit_off,
            "checkpoint": checkpoint_off,
        },
        "changes": changes,
    }


def subs_zero_form(word: int):
    """"shifted" or "extended" for SUBS XZR,Rn,Rm, else None.

    SP is only encodable in the extended form, which is what CMP SP, X16 uses
    (0xEB3063FF on real builds). That form only allocates shifts up to four, so
    the extension field is checked rather than masked away.
    """
    if word & 0xFFE0001F == 0xEB00001F and (word >> 10) & 0x3F == 0:
        return "shifted"      # imm6 = 0
    if word & 0xFFE0001F == 0xEB20001F and (word >> 10) & 0x3F == 0x18:
        return "extended"     # option=UXTX, imm3=0
    return None


def is_subs_zero(word: int) -> bool:
    return subs_zero_form(word) is not None


def valid_checkpoint_entry(img, function):
    """Validate the supported Go stack-check sequence, including its branch."""
    start, end = function["file_start"], function["file_end"]
    code = img.data[start:end]
    if img.arch == "arm64":
        if len(code) < 12:
            return False
        words = [struct.unpack_from("<I", code, i * 4)[0] for i in range(min(4, len(code) // 4))]
        # LDR X16,[X28,#16] opens every variant.
        if words[0] != 0xF9400B90:
            return False
        if len(words) >= 4 and words[1] & 0xFFC003FF == 0xD10003F1:
            # SUB X17,SP,#frame; CMP X17,X16 | CMP X16,X17; B.LS slow
            branch_at, compare = 3, words[2]
        elif is_subs_zero(words[1]):
            # Small frames compare SP with X16 directly, without the SUB.
            branch_at, compare = 2, words[1]
        else:
            return False
        form = subs_zero_form(compare)
        if form is None:
            return False
        operands = {(compare >> 5) & 0x1F, (compare >> 16) & 0x1F}
        # Register 31 is SP only in the extended form; in the shifted form it is
        # XZR, which would not compare the stack pointer at all.
        if operands not in (({16, 31}, {16, 17}) if form == "extended" else ({16, 17},)):
            return False
        if len(words) <= branch_at:
            return False
        branch = words[branch_at]
        if branch & 0xFF00001F != 0x54000009:      # B.LS
            return False
        displacement = maybe_sign_extend((branch >> 5) & 0x7FFFF, 19)
        # B.cond offsets are relative to the branch itself, not the next insn.
        destination = branch_at * 4 + displacement * 4
        return branch_at * 4 < destination <= len(code) - 4
    # CMP RSP,[R14+16] or LEA R12,[RSP-frame]; CMP R12,[R14+16].
    if code.startswith(bytes.fromhex("493b6610")):
        branch_at = 4
    elif code.startswith(bytes.fromhex("4c8da424")) and code[8:12] == bytes.fromhex("4d3b6610"):
        branch_at = 12
    elif code.startswith(bytes.fromhex("4c8d6424")) and code[5:9] == bytes.fromhex("4d3b6610"):
        branch_at = 9
    else:
        return False
    if code[branch_at:branch_at+1] == b"\x76" and len(code) >= branch_at + 2:
        destination = branch_at + 2 + struct.unpack_from("<b", code, branch_at + 1)[0]
        return branch_at + 2 <= destination < len(code)
    if code[branch_at:branch_at+2] == b"\x0f\x86" and len(code) >= branch_at + 6:
        destination = branch_at + 6 + struct.unpack_from("<i", code, branch_at + 2)[0]
        return branch_at + 6 <= destination < len(code)
    return False


def _try_upgrade_from_verified_backup(target: Path, sha256: str, backup_dir: Path | bool | None, context_limit=None):
    if backup_dir is False:
        return None
    bdir = backup_dir if isinstance(backup_dir, Path) else (Path.home() / ".gemini" / "agy-patches")
    if not bdir.is_dir():
        return None
    try:
        _, mdata, bak = select_restore_backup(target, bdir, sha256)
        if sha256 == mdata.get("patched_sha256") and bak.resolve() != target.resolve():
            bak_info = analyze_binary(bak, backup_dir=False, context_limit=context_limit)
            if bak_info["status"] == "UNPATCHED":
                bak_info["path"] = str(target)
                bak_info["target_disk_sha256"] = sha256
                bak_info["upgrade_from_backup"] = str(bak)
                return bak_info
    except Exception:
        pass
    return None


def recorded_hash_role(target: Path, sha256: str, backup_dir):
    """'original' or 'patched' when a manifest in the backup directory records it."""
    if backup_dir is False:
        return None
    bdir = backup_dir if isinstance(backup_dir, Path) else (Path.home() / ".gemini" / "agy-patches")
    if not bdir.is_dir():
        return None
    for manifest in sorted(bdir.glob(f"{target.name}-*manifest*.json")):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("sha256") == sha256:
            return "original"
        if data.get("patched_sha256") == sha256:
            return "patched"
    return None


def analyze_binary(target: Path, backup_dir: Path | bool | None = None, context_limit=None):
    data = target.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    img = BinaryImage(data)
    pcln_off, go_text_va, funcs, hosts = locate_go_functions(img)
    selected_limit = context_limit or DEFAULT_CONTEXT_LIMIT
    try:
        host, host_ambiguous = choose_trampoline_host(img, funcs, hosts, go_text_va)
        funcs = dict(funcs, trampolineHost=host)
        # Read-only analysis recognises any complete patch generated with a valid
        # threshold. The complete plan below still validates every patched byte.
        if context_limit is None:
            start = host["file_start"]
            noop = HOST_NOOP_ENTRY[img.arch]
            if data[start:start + len(noop)] == noop:
                trampoline = start + 0x20
                if img.arch == "x86_64":
                    candidate = struct.unpack_from("<I", data, trampoline + 31)[0]
                else:
                    low, high = struct.unpack_from("<II", data, trampoline + 28)
                    candidate = ((low >> 5) & 0xFFFF) | (((high >> 5) & 0xFFFF) << 16)
                if 1 <= candidate <= MAX_CONTEXT_LIMIT:
                    selected_limit = candidate
        plan = (build_x86_64_plan(img, funcs, selected_limit) if img.arch == "x86_64"
                else build_arm64_plan(img, funcs, selected_limit))
    except RuntimeError:
        upgraded = _try_upgrade_from_verified_backup(target, sha256, backup_dir, selected_limit)
        if upgraded is not None:
            return upgraded
        raise

    all_after = True
    all_fixed_before = True
    for c in plan["changes"]:
        off = int(c["offset"], 16)
        aft = bytes.fromhex(c["after"])
        bef = bytes.fromhex(c["before"])
        cur = data[off : off + len(aft)]
        if cur != aft:
            all_after = False
        if c["fixed_before"] and cur != bef:
            all_fixed_before = False

    checkpoint_needed_intact = valid_checkpoint_entry(img, funcs["checkpointNeeded"])
    if all_after and checkpoint_needed_intact:
        status = "ALREADY_PATCHED"
    elif all_fixed_before and checkpoint_needed_intact:
        # Variable original bytes must not hide an interrupted trampoline patch.
        entry = next(c for c in plan["changes"] if c["name"] == "trampolineHost_entry")
        trampoline = next(c for c in plan["changes"] if c["name"] == "trampolineHost_trampoline")
        entry_after = bytes.fromhex(entry["after"])
        entry_at = int(entry["offset"], 16)
        # Not carrying our bytes is not proof of an untouched entry: a host whose
        # prologue is not a stack check (nosplit) needs recorded evidence too.
        original_entry = (
            data[entry_at : entry_at + len(entry_after)] != entry_after
            and (not host_ambiguous
                 or backup_dir is False
                 or recorded_hash_role(target, sha256, backup_dir) == "original")
        )
        partial = False
        for change in (entry, trampoline):
            current, patched = bytes.fromhex(change["before"]), bytes.fromhex(change["after"])
            if img.arch == "arm64":
                # Alignment NOPs and the original store may occur in the discarded body.
                excluded = {8, 12, 16, 20, 24, 40} if change is trampoline else set()
                partial |= any(current[i:i+4] == patched[i:i+4]
                               for i in range(0, len(patched), 4) if i not in excluded)
            else:
                partial |= current == patched or current[:5] == patched[:5]
        status = "UNPATCHED" if original_entry and not partial else "UNKNOWN_OR_PARTIAL"
    else:
        status = "UNKNOWN_OR_PARTIAL"

    if status == "UNKNOWN_OR_PARTIAL":
        upgraded = _try_upgrade_from_verified_backup(target, sha256, backup_dir, selected_limit)
        if upgraded is not None:
            return upgraded
    return {
        "path": str(target),
        "format": img.fmt,
        "arch": img.arch,
        "size": len(data),
        "sha256": sha256,
        "pclntab_offset": hex(pcln_off),
        "go_text_va": hex(go_text_va),
        "status": status,
        "context_limit": selected_limit,
        "host_entry": "unverified" if host_ambiguous else "recognised",
        "backup_scope": "Pre-patch bytes; instruction validation is not vendor authenticity verification.",
        "field_offsets": plan["field_offsets"],
        "functions": {k: {fk: (hex(fv) if isinstance(fv, int) else fv) for fk, fv in v.items()} for k, v in funcs.items()},
        "changes": plan["changes"],
    }


def update_agy_sidecar_if_present(target: Path):
    sidecar = target.parent / "agy.version.json"
    if not sidecar.exists():
        return
    try:
        meta = json.loads(sidecar.read_text(encoding="utf-8"))
        st = target.stat()
        meta["size"] = st.st_size
        meta["mtimeMs"] = st.st_mtime_ns / 1_000_000.0
        meta["ino"] = 0
        tmp = sidecar.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, sidecar)
        print(f"  [sidecar] Updated {sidecar} (size={st.st_size}, ino=0)")
    except Exception as e:
        print(f"  [sidecar] Note: could not update {sidecar}: {e}")


def _decode_command_output(raw) -> str:
    """Decode subprocess bytes as UTF-8 first (e.g. Windows chcp 65001), falling back to locale."""
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        enc = locale.getpreferredencoding(False) or "utf-8"
        return raw.decode(enc, errors="replace")


def get_binary_version(target: Path) -> str:
    for flag in ("--version", "--stamp"):
        try:
            res = subprocess.run([str(target), flag], capture_output=True, timeout=10)
            stdout = _decode_command_output(res.stdout)
            stderr = _decode_command_output(res.stderr)
            out = (stdout + "\n" + stderr).strip()
            if out:
                first_line = out.splitlines()[0].strip()
                for line in out.splitlines():
                    if "Built at CL:" in line:
                        return "CL" + line.split("Built at CL:")[-1].strip()
                return first_line.replace(" ", "_")
        except Exception:
            pass
    return "unknown"


def unique_targets(paths):
    found = {}
    for path in paths:
        path = path.expanduser().resolve()
        found.setdefault(os.path.normcase(str(path)), path)
    return list(found.values())


def discover_default_targets() -> list[Path]:
    """Bounded discovery of backend files; no whole-disk or other-user scan."""
    home = Path.home()
    names = ("agy.exe", "language_server.exe") if sys.platform == "win32" else (
        "agy", "language_server", "language_server_macos_arm", "language_server_macos_arm64",
        "language_server_macos", "language_server_macos_x64", "language_server_macos_x86_64",
        "language_server_linux_x64", "language_server_linux_arm", "language_server_linux_arm64")
    candidates = [home / ".gemini/bin" / names[0], home / ".local/bin" / names[0]]
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry:
            candidates.extend(Path(entry) / name for name in names)
    roots = []
    if sys.platform == "win32":
        local_app_data = Path(os.environ.get("LOCALAPPDATA") or str(home / "AppData/Local"))
        candidates.append(local_app_data / "agy/bin" / names[0])
        roots.append(local_app_data / "Programs")
        for key in ("ProgramFiles", "ProgramFiles(x86)"):
            if os.environ.get(key):
                roots.append(Path(os.environ[key]))
    elif sys.platform == "darwin":
        roots.extend((Path("/Applications"), home / "Applications"))
    else:
        roots.extend((Path("/opt"), Path("/usr/share"), Path("/usr/lib"), home / ".local/share"))
    # Only known product directory names; never recursively walk arbitrary apps.
    for root in roots:
        try:
            products = list(root.iterdir()) if root.is_dir() else []
        except OSError as exc:
            print(f"Discovery note: cannot inspect {root}: {exc}")
            continue
        for product in products:
            if "antigravity" not in product.name.lower() or not product.is_dir():
                continue
            resources = product / "Contents/Resources" if product.suffix.lower() == ".app" else product / "resources"
            locations = (product, product / "bin", resources / "bin", resources / "app/bin",
                         resources / "app/extensions/antigravity/bin",
                         resources / "app/extensions/agy/bin")
            for location in locations:
                candidates.extend(location / name for name in names)
    return unique_targets(c for c in candidates if c.is_file())


def patch_target(target: Path, backup_dir: Path, dry_run: bool = False, context_limit=DEFAULT_CONTEXT_LIMIT):
    info = analyze_binary(target, backup_dir=backup_dir, context_limit=context_limit)
    print(f"\nTarget : {info['path']}")
    print(f"Format : {info['format']} {info['arch']} ({info['size']} bytes)")
    print(f"SHA256 : {info['sha256']}")
    print(f"pclntab: {info['pclntab_offset']} | Go text VA: {info['go_text_va']}")
    print(f"Offsets: {info['field_offsets']}")
    print(f"Status : {info['status']}")

    for c in info["changes"]:
        print(f"  - [{c['offset']}] ({c['va']}) {c['purpose']}")
        print(f"      before: {c['before']}")
        print(f"      after : {c['after']}")

    if dry_run:
        return info

    if info["status"] == "ALREADY_PATCHED":
        print("  -> Already patched! Nothing to do.")
        update_agy_sidecar_if_present(target)
        return info

    if info["status"] != "UNPATCHED":
        raise RuntimeError(f"Refusing to patch {target}: binary state is {info['status']}")

    ver = get_binary_version(target)
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_file = backup_dir / f"{target.name}-{ver}-original-{info['sha256'][:16]}.bak"
    target_disk_sha256 = info.get("target_disk_sha256", info["sha256"])
    # Rollback must restore what is on disk now, which differs from the original
    # bytes when upgrading a binary that still carries the previous patch.
    rollback_bytes = target.read_bytes()
    if hashlib.sha256(rollback_bytes).hexdigest() != target_disk_sha256:
        raise RuntimeError("Backend changed during analysis; rerun before patching")
    raw_bytes = Path(info["upgrade_from_backup"]).read_bytes() if info.get("upgrade_from_backup") else rollback_bytes
    if hashlib.sha256(raw_bytes).hexdigest() != info["sha256"]:
        raise RuntimeError("Original source bytes failed SHA256 verification")
    if backup_file.exists():
        bak_sha = hashlib.sha256(backup_file.read_bytes()).hexdigest()
        if bak_sha != info["sha256"]:
            raise RuntimeError(f"Backup file {backup_file} exists with different SHA256!")
        # Windows requires a writable handle for fsync; r+b preserves contents.
        with backup_file.open("r+b") as backup:
            os.fsync(backup.fileno())
    else:
        with backup_file.open("xb") as backup:
            backup.write(raw_bytes)
            backup.flush()
            os.fsync(backup.fileno())
    sync_directory(backup_dir)
    if hashlib.sha256(backup_file.read_bytes()).hexdigest() != info["sha256"]:
        raise RuntimeError("Original backup failed SHA256 verification")
    print(f"  [backup] Saved original to {backup_file}")

    out = bytearray(raw_bytes)
    for c in info["changes"]:
        off = int(c["offset"], 16)
        bef = bytes.fromhex(c["before"])
        aft = bytes.fromhex(c["after"])
        assert len(bef) == len(aft)
        if out[off : off + len(bef)] != bef:
            raise RuntimeError(f"Byte mismatch at {c['offset']} ({c['purpose']})")
        out[off : off + len(aft)] = aft

    assert len(out) == len(raw_bytes)
    info["backup_path"] = str(backup_file)
    info["version"] = ver

    resolved_target = _resolved(target) or target
    path_tag = hashlib.sha256(os.path.normcase(str(resolved_target)).encode("utf-8")).hexdigest()[:8]
    manifest_file = backup_dir / f"{target.name}-{ver}-manifest-{info['sha256'][:16]}-{path_tag}.json"

    fd, tmp_path_str = tempfile.mkstemp(prefix=f".{target.name}-patch-", dir=str(target.parent))
    tmp_path = Path(tmp_path_str)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(out)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp_path, target.stat().st_mode & 0o777)
        except Exception:
            pass
        if info["format"] == "Mach-O":
            if sys.platform != "darwin":
                raise RuntimeError("Mach-O patching requires macOS codesign")
            # Sign and verify the temporary file before replacing the backend.
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(tmp_path)],
                           check=True, capture_output=True, encoding="utf-8", errors="replace")
            subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(tmp_path)],
                           check=True, capture_output=True, encoding="utf-8", errors="replace")
            if analyze_binary(tmp_path)["status"] != "ALREADY_PATCHED":
                raise RuntimeError("Signed binary failed patch verification")
        patched_sha256 = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
        info["patched_sha256"] = patched_sha256
        info["patched_size"] = tmp_path.stat().st_size
        # Keep the installed patch's restore record until replacement succeeds,
        # including across crashes or a failure syncing the new manifest.
        manifest_file = manifest_file.with_name(
            f"{manifest_file.stem}-{patched_sha256[:16]}.json")
        # Persist the record that identifies the new hash before the binary can
        # land, so a successful replacement always has a restore entry; drop it
        # again only when the target on disk is confirmed untouched/rolled back.
        previous_manifest = manifest_file.read_bytes() if manifest_file.exists() else None
        write_manifest(manifest_file, info)
        try:
            replace_with_retry(tmp_path, target, target_disk_sha256, rollback_bytes=rollback_bytes)
        except BaseException:
            try:
                disk_now_sha256 = hashlib.sha256(target.read_bytes()).hexdigest()
            except OSError:
                disk_now_sha256 = None
            if disk_now_sha256 == target_disk_sha256:
                if previous_manifest is None:
                    manifest_file.unlink(missing_ok=True)
                else:
                    manifest_file.write_bytes(previous_manifest)
            elif disk_now_sha256 != patched_sha256:
                info["interrupted_write"] = True
                if disk_now_sha256:
                    info["corrupted_disk_sha256"] = disk_now_sha256
                try:
                    write_manifest(manifest_file, info)
                except OSError:
                    pass
            raise
    except PermissionError as e:
        raise RuntimeError(
            f"PermissionError replacing {target} (file is locked by a running Antigravity/agy process).\n"
            f"Close Antigravity IDE / Desktop / CLI first, or pass --kill to stop running backend processes."
        ) from e
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass

    update_agy_sidecar_if_present(target)
    if analyze_binary(target)["status"] != "ALREADY_PATCHED":
        raise RuntimeError(f"Post-write patch verification failed for {target}; original backup: {backup_file}")
    print(f"  [patched] Successfully patched {target}")
    print(f"  [patched] New SHA256: {patched_sha256}")
    print(f"  [manifest] Saved to {manifest_file}")
    return info


def restore_target(target: Path, backup_dir: Path):
    before_bytes = target.read_bytes()
    before_sha256 = hashlib.sha256(before_bytes).hexdigest()
    print(f"\nTarget : {target} (SHA256: {before_sha256})")
    mf, mdata, bak = select_restore_backup(target, backup_dir, before_sha256)
    bak_bytes = bak.read_bytes()
    if hashlib.sha256(bak_bytes).hexdigest() != mdata["sha256"]:
        raise RuntimeError(f"Backup hash mismatch: {bak}")
    fd, tmp_str = tempfile.mkstemp(prefix=f".{target.name}-restore-", dir=str(target.parent))
    tmp_p = Path(tmp_str)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(bak_bytes)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp_p, target.stat().st_mode & 0o777)
        except Exception:
            pass
        replace_with_retry(tmp_p, target, before_sha256, rollback_bytes=before_bytes)
    finally:
        if tmp_p.exists():
            try:
                tmp_p.unlink()
            except Exception:
                pass
    update_agy_sidecar_if_present(target)
    if hashlib.sha256(target.read_bytes()).hexdigest() != mdata["sha256"]:
        raise RuntimeError(f"Restored file hash mismatch: {target}")
    if mdata.get("interrupted_write") or "corrupted_disk_sha256" in mdata:
        cleaned = {k: v for k, v in mdata.items() if k not in ("interrupted_write", "corrupted_disk_sha256")}
        try:
            write_manifest(mf, cleaned)
        except OSError:
            pass
    print(f"  [restored] Restored original {mdata['sha256']} from {bak}")
    return {"path": str(target), "operation": "restore", "status": "RESTORED",
            "before_sha256": before_sha256, "restored_sha256": mdata["sha256"],
            "backup_path": str(bak), "manifest_path": str(mf)}


def kill_running_backends(targets):
    for process in running_backends(targets):
        print(f"Stopping PID={process['pid']} name={process['name']}")
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/PID", str(process['pid'])], check=True, capture_output=True)
        else:
            os.kill(process["pid"], 15)
    time.sleep(0.5)


def running_backends(targets):
    """Match executable names, never arbitrary command-line substrings."""
    names = {p.name.lower() for p in targets}
    if sys.platform.startswith("linux"):
        selected = {str(p.resolve()) for p in targets}
        found = []
        for directory in Path("/proc").iterdir():
            if not directory.name.isdigit():
                continue
            try:
                executable = os.readlink(directory / "exe")
                if executable.endswith(" (deleted)"):
                    executable = executable[:-10]
            except FileNotFoundError:
                continue  # Process exited, or kernel thread has no executable.
            except PermissionError:
                # Inaccessible processes must not silently bypass the guard.
                name = (directory / "comm").read_text(encoding="utf-8", errors="replace").strip()
                if any(n[:15] == name for n in names):
                    raise RuntimeError(f"Cannot inspect possible backend PID={directory.name} name={name}")
                continue
            if executable in selected or str(Path(executable).resolve()) in selected:
                found.append({"pid": int(directory.name), "name": Path(executable).name})
        return found
    if os.name == "nt":
        result = subprocess.run(["tasklist", "/FO", "CSV", "/NH"],
                                check=True, capture_output=True)
        text = _decode_command_output(result.stdout)
        return [{"pid": int(row[1]), "name": row[0]} for row in csv.reader(text.splitlines())
                if len(row) >= 2 and row[0].lower() in names]
    result = subprocess.run(["ps", "-axo", "pid=,comm="],
                            check=True, capture_output=True)
    found = []
    for line in _decode_command_output(result.stdout).splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and Path(parts[1]).name.lower() in names:
            found.append({"pid": int(parts[0]), "name": Path(parts[1]).name})
    return found


def wait_for_backends(targets):
    while True:
        processes = running_backends(targets)
        if not processes:
            return
        print("\n发现正在运行的后端，请先关闭对应 IDE / CLI：")
        for process in processes:
            print(f"  PID={process['pid']}  name={process['name']}")
        try:
            answer = input("关闭后输入 Y 确认并重新检查；其他输入取消 / Close processes, then Y to retry: ")
        except EOFError:
            raise SystemExit("No interactive input available; close the listed processes and rerun. No backend replaced.")
        if answer.strip().lower() != "y":
            raise SystemExit("Cancelled. No backend replaced.")


def is_windows() -> bool:
    return os.name == "nt"


def _replace_atomic(source, target):
    """os.replace, retried briefly: antivirus scanners can fail it with WinError 6."""
    for attempt in range(3):
        try:
            os.replace(source, target)
            return
        except OSError as e:
            if not is_windows() or getattr(e, "winerror", None) != 6 or attempt == 2:
                raise
            time.sleep(0.2)


def _overwrite_file(target, payload):
    with target.open("r+b") as handle:
        handle.write(payload)
        handle.truncate()
        handle.flush()
        os.fsync(handle.fileno())


def overwrite_in_place(source, target, rollback_bytes):
    """Write source over target without a rename, restoring rollback_bytes on any failure."""
    payload = Path(source).read_bytes()
    try:
        _overwrite_file(target, payload)
        if hashlib.sha256(target.read_bytes()).hexdigest() != hashlib.sha256(payload).hexdigest():
            raise RuntimeError(f"in-place write of {target} did not verify")
    except BaseException:
        try:
            _overwrite_file(target, rollback_bytes)
        except Exception as restore_error:
            raise RuntimeError(
                f"{target} could not be written and restoring the verified bytes also failed "
                f"({restore_error}). Run --restore before launching Antigravity.") from restore_error
        raise
    Path(source).unlink()


def replace_with_retry(source, target, expected_sha256, rollback_bytes=None):
    while True:
        wait_for_backends([target])
        if hashlib.sha256(target.read_bytes()).hexdigest() != expected_sha256:
            raise RuntimeError(f"Backend changed before replacement: {target}; rerun the check")
        try:
            _replace_atomic(source, target)
            return
        except PermissionError:
            print(f"无法替换 {target}：文件被占用或目录不可写。")
            for process in running_backends([target]):
                print(f"  PID={process['pid']}  name={process['name']}")
            try:
                answer = input("关闭占用进程或解决权限后输入 Y 重试，其他输入取消: ")
            except EOFError:
                raise SystemExit("Replacement cancelled: no interactive input available.")
            if answer.strip().lower() != "y":
                raise SystemExit("Replacement cancelled.")
        except OSError as e:
            # Some Python builds (Microsoft Store) cannot rename over files under
            # AppData\Local\Programs. Overwrite only when the verified bytes are in
            # hand, so a failed write can be rolled back instead of left truncated.
            if not is_windows() or getattr(e, "winerror", None) != 6:
                raise
            if rollback_bytes is None:
                raise RuntimeError(
                    f"Cannot replace {target}: this Python build refuses to rename over it "
                    f"(WinError 6) and no verified rollback copy is available. File left unchanged."
                ) from e
            print(f"  [warn] {target} 不支持原子替换 (WinError 6)，改为原地写入，失败时回滚"
                  f" / in-place write with rollback")
            overwrite_in_place(source, target, rollback_bytes)
            return


def inspect_context(conversation_id=None, db_path=None):
    """Read historical request metadata; absence or parse failure is never 'locked'."""
    from verify_session import inspect_session, database_activity, find_conversation_db, ACCEPTED_LIMITS
    location = {}
    try:
        target_db = db_path.expanduser().resolve() if db_path else find_conversation_db(conversation_id)
        location["db_path"] = str(target_db)
        location["recorded_at"] = database_activity(target_db)
        report = inspect_session(db_path=target_db)
        latest = report["latest_turn"]
        gen_lim = latest["gen_max_context_tokens"]
        exec_lim = latest.get("executor_max_token_limit")
        if gen_lim in ACCEPTED_LIMITS and (exec_lim is None or exec_lim in ACCEPTED_LIMITS):
            state = "EXPECTED_WINDOW"
        elif gen_lim == 256000 and (exec_lim is None or exec_lim == 256000):
            state = "LIMITED_256K"
        elif exec_lim is not None and gen_lim != exec_lim:
            state = "MIXED_LIMITS"
        else:
            state = "OTHER_WINDOW"
        report["state"] = state
        report.update(location)
        report["scope"] = "Latest stored request only; model and current running backend are not verified."
        return report
    except (Exception, SystemExit) as exc:
        return {**location, "state": "UNKNOWN", "error": str(exc),
                "scope": "No conclusion about context limit; DB may be absent, busy, empty or use a new schema."}


def inspect_contexts(conversation_id=None, db_path=None):
    if conversation_id or db_path:
        return [inspect_context(conversation_id, db_path)]
    from verify_session import conversation_dirs, database_activity
    reports = []
    for directory in conversation_dirs():
        try:
            databases = list(directory.glob("*.db"))
            if databases:
                report = inspect_context(db_path=max(databases, key=database_activity))
            else:
                report = {"state": "UNKNOWN", "error": "No conversation database found"}
            report["source"] = str(directory)
            reports.append(report)
        except OSError as exc:
            reports.append({"source": str(directory), "state": "UNKNOWN", "error": str(exc)})
    return reports


def _ensure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _enable_ansi() -> bool:
    _ensure_utf8_stdio()
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if not k32.GetConsoleMode(h, ctypes.byref(mode)):
                return bool(os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"))
            if not (mode.value & 0x0004):
                if not k32.SetConsoleMode(h, mode.value | 0x0004):
                    return False
            return True
        except Exception:
            return False
    return True


def _style(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _backend_role(path_str: str) -> str:
    low = path_str.lower().replace("\\", "/")
    if "language_server" in Path(path_str).name.lower():
        return "Desktop App"
    if "/.gemini/bin/" in low:
        return "IDE / CLI"
    return "CLI / Backend"


def _short_db_label(session: dict) -> str:
    src = Path(session.get("source", "")).parent.name or "session"
    if "db_path" in session:
        stem = Path(session["db_path"]).stem
        short_id = f"{stem[:8]}..{stem[-4:]}" if len(stem) > 14 else stem
        return f"{src} ({short_id})"
    return src


def preflight(targets, conversation_id=None, db_path=None, backup_dir: Path | bool | None = None, context_limit=None):
    binaries = []
    for target in targets:
        target = target.expanduser().resolve()
        try:
            info = analyze_binary(target, backup_dir=backup_dir, context_limit=context_limit)
            info["compatible"] = info["status"] in ("UNPATCHED", "ALREADY_PATCHED")
            binaries.append(info)
        except Exception as exc:
            binaries.append({"path": str(target), "status": "UNSUPPORTED_OR_UNRECOGNIZED",
                             "compatible": False, "error": str(exc)})
    compatible = bool(binaries) and all(b["compatible"] for b in binaries)
    sessions = inspect_contexts(conversation_id, db_path)
    report = {"binaries": binaries, "compatible": compatible, "sessions": sessions,
              "session": max(sessions, key=lambda s: s.get("recorded_at", 0))}

    c_on = _enable_ansi()
    bar = "=" * 72
    sep = "-" * 72
    print("\n" + _style(bar, "1;36", c_on))
    print(_style("  Antigravity 1M Context Patcher  |  预检报告 / Preflight Check", "1", c_on))
    print(_style(bar, "1;36", c_on))

    print("\n  " + _style("[1] 后端程序 / Backend Binaries", "1", c_on))
    print("  " + _style(sep[:68], "2", c_on))
    if not binaries:
        print("  " + _style("[✗ 未找到 / NOT FOUND]", "1;31", c_on) + " 请通过 --target <path> 指定路径 / Specify --target <path>")
    for idx, info in enumerate(binaries, 1):
        p_obj = Path(info["path"])
        role = _backend_role(info["path"])
        st = info["status"]
        if st == "ALREADY_PATCHED":
            st_badge = _style("[✓ 已打补丁 / ALREADY_PATCHED]", "1;32", c_on)
            compat_badge = _style("[✓ 兼容 / Compatible]", "32", c_on)
        elif info.get("upgrade_from_backup"):
            st_badge = _style("[↑ 可升级 / UPGRADE AVAILABLE]", "1;33", c_on)
            compat_badge = _style("[✓ 已校验原版备份 / Verified original backup]", "32", c_on)
        elif st == "UNPATCHED":
            st_badge = _style("[● 未打补丁 / UNPATCHED]", "1;33", c_on)
            compat_badge = _style("[✓ 可打补丁 / Ready to Patch]", "1;32", c_on)
        else:
            st_badge = _style(f"[✗ 不兼容 / {st}]", "1;31", c_on)
            compat_badge = _style("[✗ 无法修改 / Incompatible]", "31", c_on)

        meta = ""
        if "error" not in info:
            disk_sha256 = info.get("target_disk_sha256", info["sha256"])
            meta = _style(f"({info['format']} {info['arch']}, {len(info['changes'])} sites, sha256:{disk_sha256[:10]}..)", "2", c_on)
        print(f"  #{idx}  " + _style(p_obj.name, "1", c_on) + f"  [{role}]  {meta}")
        print(f"      Path   : {info['path']}")
        print(f"      Status : {st_badge}  {compat_badge}")
        if "error" in info:
            print(f"      Reason : " + _style(info["error"], "31", c_on))
        else:
            host = info["functions"]["trampolineHost"]["symbol"].rsplit(".", 1)[-1]
            note = "  [入口未识别 / entry not recognised]" if info.get("host_entry") == "unverified" else ""
            print(f"      Host   : {host}{note}")
            print(f"      Budget : {info.get('context_limit', DEFAULT_CONTEXT_LIMIT):,} tokens")
        if idx < len(binaries):
            print()

    print("\n  " + _style("[2] 近期活跃会话上下文 / Recent Active Sessions (DB Snapshot)", "1", c_on))
    print("  " + _style(sep[:68], "2", c_on))
    display_sessions = list(sessions)
    if not conversation_id and not db_path:
        from verify_session import conversation_dirs, database_activity
        already_by_path = {s.get("db_path"): s for s in sessions if "db_path" in s}
        recent_list = []
        for d in conversation_dirs():
            try:
                cand_dbs = sorted(d.glob("*.db"), key=database_activity, reverse=True)[:5] if d.is_dir() else []
            except OSError:
                cand_dbs = []
            for db_f in cand_dbs:
                resolved_str = str(db_f.expanduser().resolve())
                r_ctx = already_by_path.get(resolved_str)
                if r_ctx is None:
                    r_ctx = inspect_context(db_path=db_f)
                    r_ctx["source"] = str(d)
                recent_list.append(r_ctx)
        recent_list.sort(key=lambda x: x.get("recorded_at", 0), reverse=True)
        if recent_list:
            display_sessions = recent_list[:5]

    for s_idx, session in enumerate(display_sessions, 1):
        st = session["state"]
        if st == "EXPECTED_WINDOW":
            ctx_badge = _style("[i 当前上下文 / CURRENT CONTEXT]", "1;36", c_on)
        elif st == "LIMITED_256K":
            ctx_badge = _style("[! 256K 限制 / LIMITED_256K]", "1;33", c_on)
        elif st == "MIXED_LIMITS":
            ctx_badge = _style("[~ 混合水位 / MIXED_LIMITS]", "1;36", c_on)
        elif st == "OTHER_WINDOW":
            ctx_badge = _style("[i 其他窗口 / OTHER_WINDOW]", "36", c_on)
        else:
            ctx_badge = _style("[? 未知 / UNKNOWN]", "2", c_on)

        if "latest_turn" in session:
            lt = session["latest_turn"]
            req_lim = lt["gen_max_context_tokens"]
            exe_lim = lt.get("executor_max_token_limit")
            used = lt.get("gen_used_tokens")
            ago_str = ""
            if session.get("recorded_at"):
                ago_sec = max(0, int(time.time() - session["recorded_at"]))
                ago_str = f"{ago_sec}s" if ago_sec < 60 else (f"{ago_sec // 60}m" if ago_sec < 3600 else f"{ago_sec // 3600}h")
            src_name = Path(session.get("source", str(Path(session["db_path"]).parent))).parent.name
            surface = "CLI" if "cli" in src_name.lower() else "IDE/App"
            cid_short = Path(session["db_path"]).stem[:8]
            proj = session.get("project") or "-"
            time_tag = f"[{ago_str:>3}]" if ago_str else ""
            m_name = lt.get("model_name")
            m_id = lt.get("model_id")
            model_tag = f"{m_name}#{m_id}" if (m_name and m_id) else (m_name or (f"model#{m_id}" if m_id else ""))
            meta_str = f"({surface}, {model_tag}, turn #{lt['gen_idx']})" if model_tag else f"({surface}, turn #{lt['gen_idx']})"
            print(f"  #{s_idx}  {time_tag} {_style(cid_short, '1', c_on)}  {_style(f'[{proj}]', '1;36', c_on)}  {_style(meta_str, '2', c_on)}  {ctx_badge}")
            if used is not None and req_lim:
                pct = used / req_lim * 100.0
                filled = min(16, int(round(16 * used / req_lim)))
                bar_str = "█" * filled + "░" * (16 - filled)
                bar_color = "32" if pct < 75 else ("33" if pct < 90 else "31")
                executor = f"  |  Executor={exe_lim:,}" if exe_lim is not None else ""
                print(f"      Usage : {_style(bar_str, bar_color, c_on)}  {used:,} / {req_lim:,} tokens ({pct:.1f}%){executor}")
            else:
                exe_str = f"{exe_lim:,}" if exe_lim is not None else "-"
                print(f"      Limits: Request={req_lim:,}  |  Executor={exe_str}")
            if session.get("preview"):
                print(f"      Topic : {_style(session['preview'], '2', c_on)}")
            if s_idx < len(display_sessions):
                print()
        else:
            label = _short_db_label(session)
            print(f"  *   {label:<32} {ctx_badge}  ({_style(session['error'], '2', c_on)})")

    print("\n  " + _style("Note: 仅反映历史请求记录；打补丁重启并发送新消息后刷新 / DB reflects past turns only.", "2", c_on))

    unpatched_cnt = sum(1 for b in binaries if b["status"] == "UNPATCHED")
    patched_cnt = sum(1 for b in binaries if b["status"] == "ALREADY_PATCHED")
    print("\n" + _style(bar, "1;36", c_on))
    if not compatible:
        summary = _style("✗ 存在不兼容的后端，未做任何修改 / Incompatible binary found (no changes made)", "1;31", c_on)
    elif unpatched_cnt > 0:
        summary = _style(f"✓ 发现 {unpatched_cnt} 个可打补丁的后端 (已打补丁: {patched_cnt}) / {unpatched_cnt} ready to patch ({patched_cnt} already patched)", "1;32", c_on)
    else:
        summary = _style(f"✓ 全部 {patched_cnt} 个后端均已打过补丁 / All {patched_cnt} backend(s) already patched", "1;32", c_on)
    print(f"  结论 / Summary : {summary}")
    print(_style(bar, "1;36", c_on))
    return report


def select_restore_backup(target, backup_dir, current=None):
    current = current or hashlib.sha256(target.read_bytes()).hexdigest()
    target_resolved = _resolved(target)
    corrupted_match = None
    for path in sorted(backup_dir.glob(f"{target.name}-*-manifest-*.json"), reverse=True):
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("Manifest must be an object")
            original = manifest["sha256"]
            if not isinstance(original, str) or len(original) != 64 or any(c not in "0123456789abcdef" for c in original):
                raise ValueError("Invalid original SHA256")
            backup = Path(manifest["backup_path"])
            if not backup.is_file() or hashlib.sha256(backup.read_bytes()).hexdigest() != original:
                raise ValueError("Backup missing or hash mismatch")
            if current in (manifest.get("patched_sha256"), original):
                return path, manifest, backup
            recorded = manifest.get("path")
            recorded_resolved = _resolved(Path(recorded)) if isinstance(recorded, str) and recorded else None
            corrupted_sha = _manifest_hash(manifest.get("corrupted_disk_sha256"))
            if (corrupted_match is None
                    and target_resolved is not None
                    and recorded_resolved == target_resolved
                    and manifest.get("interrupted_write") is True
                    and corrupted_sha
                    and current == corrupted_sha):
                corrupted_match = (path, manifest, backup)
        except (ValueError, TypeError, KeyError, OSError) as exc:
            print(f"  [backup warning] Skipping invalid manifest {path}: {exc}")
    if corrupted_match is not None:
        return corrupted_match
    raise RuntimeError(f"No verified matching backup for {target} in {backup_dir}")


def find_restore_backup(target, backup_dir):
    return select_restore_backup(target, backup_dir)[2]


def sync_directory(directory):
    # Windows does not support opening directories through os.open.
    if os.name == "nt":
        return
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_manifest(path, report):
    fd, filename = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=str(path.parent))
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(json.dumps(report, indent=2) + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


def confirm_actions(targets, backup_dir, restore=False):
    print("\n准备恢复原版 / Restore originals:" if restore else "\n准备备份并修改 / Back up and patch:")
    for target in targets:
        print(f"  {target}")
    print(f"Backup : {backup_dir}")
    try:
        answer = input("输入 Y 继续，其他输入取消 / Continue? [y/N]: ")
    except EOFError:
        raise SystemExit("Cancelled: interactive Y confirmation is required. No files modified.")
    if answer.strip().lower() != "y":
        raise SystemExit("Cancelled. No files modified.")


def parse_context_limit(value):
    try:
        limit = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("Context limit must be an integer token count")
    if not 1 <= limit <= MAX_CONTEXT_LIMIT:
        raise argparse.ArgumentTypeError(f"Context limit must be between 1 and {MAX_CONTEXT_LIMIT} tokens")
    return limit


def choose_context_limit():
    print("\n自动压缩阈值 / Auto-compaction threshold:")
    print("  1) 512K — 512000 tokens（默认 / default）")
    print("  2) 734K — 734000 tokens")
    while True:
        try:
            answer = input("选择 / Choose [1/2] (Enter = 1): ").strip()
        except EOFError:
            raise SystemExit("Cancelled: no interactive input available.")
        if answer in ("", "1"):
            return DEFAULT_CONTEXT_LIMIT
        if answer == "2":
            return HIGH_CONTEXT_LIMIT
        print("请输入 1 或 2 / Enter 1 or 2.")


def confirm_backup_retention() -> bool:
    """True to prune backups of builds that are no longer installed (default)."""
    print("\n老版本备份 / Old-version backups:")
    print("  1) 保留当前版本的原版与清单，打完补丁后清理老版本备份（默认）")
    print("     Keep this build's original, prune backups of older builds afterwards (default)")
    print("  2) 保留全部已有备份 / Keep every existing backup")
    try:
        answer = input("选择 / Choose [1/2] (Enter = 1): ").strip()
    except EOFError:
        print("No input: keeping all backups.")
        return False
    if answer in ("", "1"):
        return True
    if answer == "2":
        return False
    print(f"Unrecognised {answer!r}: keeping all backups.")
    return False


def _resolved(path: Path):
    """Canonical path, or None when it cannot be resolved (loops, NUL, I/O)."""
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _manifest_hash(value) -> str:
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return value.lower()
    return ""


def prune_old_backups(backup_dir: Path, targets) -> list:
    """Remove original/manifest pairs belonging to a build that was replaced.

    A pair is deleted only when its manifest names the same file that is
    installed here, both recorded hashes are complete, and neither matches that
    file. Another installation, another path, an unresolvable or incomplete
    record and symlinks are all left untouched, and nothing outside the backup
    directory is ever removed.
    """
    # Resolve once: macOS maps /var to /private/var, so an unresolved caller path
    # would never be a prefix of the resolved file paths below.
    base = _resolved(backup_dir)
    if base is None or not base.is_dir():
        return []
    installed, current, path_hash = set(), {}, {}
    for target in targets:
        resolved = _resolved(target)
        if resolved is None:
            continue
        try:
            digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
        except OSError:
            continue
        current.setdefault(resolved.name, set()).add(digest)
        path_hash[resolved] = digest
        installed.add(resolved)
    entries = []
    for manifest in sorted(base.glob("*manifest*.json")):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            entries.append((manifest, data))
    keep, stale = set(), []
    for manifest, data in entries:
        hashes = current.get(manifest.name.split("-", 1)[0])
        backup = data.get("backup_path")
        backup_path = Path(backup) if isinstance(backup, str) and backup else None
        if not hashes:
            keep.add(manifest)
            if backup_path:
                keep.add(backup_path)
            continue            # no such binary installed here: not ours to judge
        original = _manifest_hash(data.get("sha256"))
        patched = _manifest_hash(data.get("patched_sha256"))
        recorded = data.get("path")
        recorded_path = _resolved(Path(recorded)) if isinstance(recorded, str) and recorded else None
        if not (original and patched and recorded_path is not None and recorded_path in installed):
            # Incomplete record, another installation, or one this run did not
            # inspect: nothing here proves the pair is stale.
            keep.add(manifest)
            if backup_path:
                keep.add(backup_path)
            continue
        installed_digest = path_hash.get(recorded_path)
        if installed_digest in (patched, original):
            keep.add(manifest)
            if backup_path:
                keep.add(backup_path)
        else:
            stale.append((manifest, backup_path))
    keep_resolved = {r for r in (_resolved(p) for p in keep) if r is not None}
    removed = []
    for manifest, backup_path in stale:
        # Backup first: a failed removal must not orphan the backup.
        for path in (backup_path, manifest):
            if path is None:
                continue
            resolved = _resolved(path)
            if resolved is None:
                continue
            try:
                resolved.relative_to(base)
            except ValueError:
                continue
            if (resolved in keep_resolved or path.is_symlink()
                    or not resolved.is_file()):
                continue
            try:
                size = resolved.stat().st_size
                path.unlink()
            except OSError:
                break
            removed.append((path, size))
    return removed


def validate_report_path(path, targets, backup_dir):
    if path is None:
        return
    path = path.expanduser()
    # Refuse all existing files, including hard links and dangling symlinks.
    if path.exists() or path.is_symlink():
        raise ValueError(f"Report already exists; choose a new filename: {path}")
    resolved = path.expanduser().resolve()
    if resolved in targets or resolved == backup_dir or backup_dir in resolved.parents:
        raise ValueError("Report must not overlap a backend or backup directory")
    if resolved.suffix.lower() in (".db", ".sqlite", ".bak", ".exe"):
        raise ValueError("Use a new JSON report filename, not a backend/database/backup filename")


def write_report(path, report):
    # Exclusive creation closes the validation/write race and never truncates files.
    with path.expanduser().open("x", encoding="utf-8") as output:
        output.write(json.dumps(report, indent=2) + "\n")


def main():
    _ensure_utf8_stdio()
    ap = argparse.ArgumentParser(description="Auto-locate (via Go pclntab) and patch Antigravity 1M context & rules budgets.")
    ap.add_argument("--target", type=Path, action="append", help="Path to agy / language_server binary (repeatable). Defaults to auto-discovered installations.")
    ap.add_argument("--check", "--dry-run", dest="dry_run", action="store_true", help="Read-only check: locate symbols, verify patterns, and print patch plan without modifying files.")
    ap.add_argument("--status", action="store_true", help="Read-only binary compatibility and recorded session context check (same as --check).")
    ap.add_argument("--conversation-id", help="Inspect this conversation instead of the newest database.")
    ap.add_argument("--db", type=Path, help="Inspect an explicit conversation database (read-only).")
    ap.add_argument("--restore", action="store_true", help="Restore original unpatched binary from backup.")
    ap.add_argument("--kill", action="store_true", help="Terminate running agy.exe / language_server.exe processes before patching.")
    ap.add_argument("--backup-dir", type=Path, default=Path.home() / ".gemini" / "agy-patches", help="Directory to store original backups and manifests.")
    ap.add_argument("--json-out", type=Path, help="Optional path to write full analysis/patch report as JSON.")
    ap.add_argument("--context-limit", type=parse_context_limit, help=f"Auto-compaction token budget (1..{MAX_CONTEXT_LIMIT}); skips the 512K/734K menu. Default menu choice: 512000.")
    args = ap.parse_args()
    args.dry_run = args.dry_run or args.status
    if args.restore and args.dry_run:
        ap.error("--restore cannot be combined with --check/--dry-run")
    if args.restore and args.context_limit is not None:
        ap.error("--context-limit cannot be combined with --restore")
    if args.db and args.conversation_id:
        ap.error("Choose --db or --conversation-id, not both")

    targets = unique_targets(args.target) if args.target else discover_default_targets()
    args.backup_dir = args.backup_dir.expanduser().resolve()
    try:
        validate_report_path(args.json_out, targets, args.backup_dir)
    except ValueError as exc:
        ap.error(str(exc))
    context_limit = args.context_limit
    if not args.dry_run and not args.restore and targets and context_limit is None:
        context_limit = choose_context_limit()
    if context_limit is not None:
        print(f"Auto-compaction threshold: {context_limit:,} tokens")
    report = preflight(targets, args.conversation_id, args.db, backup_dir=args.backup_dir,
                       context_limit=context_limit)
    if args.dry_run:
        if args.json_out:
            write_report(args.json_out, report)
        raise SystemExit(0 if report["compatible"] else 2)
    if not report["compatible"] and not (args.restore and targets):
        sys.exit("Preflight failed: no files modified. Specify --target to select supported backends or re-locate unsupported builds.")
    actions = targets if args.restore else [Path(b["path"]) for b in report["binaries"] if b["status"] == "UNPATCHED"]
    if not actions:
        print("All selected backends are already patched; nothing to modify.")
        if args.json_out:
            write_report(args.json_out, report)
        return
    if args.restore:
        for target in actions:
            print(f"Restore backup: {find_restore_backup(target, args.backup_dir)}")
    confirm_actions(actions, args.backup_dir, args.restore)
    prune_old = confirm_backup_retention() if not args.restore else False

    if args.kill and not args.dry_run:
        print("Stopping running backend processes (agy / language_server)...")
        kill_running_backends(actions)

    wait_for_backends(actions)

    results = []
    for t in actions:
        t = t.expanduser().resolve()
        if not t.exists():
            sys.exit(f"Target does not exist: {t}")
        if args.restore:
            results.append(restore_target(t, args.backup_dir))
        else:
            res = patch_target(t, args.backup_dir, dry_run=args.dry_run, context_limit=context_limit)
            results.append(res)

    if prune_old:
        removed = prune_old_backups(args.backup_dir, targets)
        for path, _ in removed:
            print(f"  [prune] {path.name}")
        if removed:
            freed = sum(size for _, size in removed)
            amount = f"{freed / (1024 * 1024):.0f} MiB" if freed >= 1024 * 1024 else f"{freed / 1024:.0f} KiB"
            print(f"  [prune] 已清理 {len(removed)} 个老版本备份文件，释放 {amount}"
                  f" / removed {len(removed)} old-version files, {amount} freed")
        else:
            print("  [prune] 没有需要清理的老版本备份 / no old-version backups to prune")

    if args.json_out and results:
        write_report(args.json_out, results)
        print(f"\nWrote JSON report to {args.json_out}")


if __name__ == "__main__":
    main()

