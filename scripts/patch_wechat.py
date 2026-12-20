#!/usr/bin/env python3
"""Mach-O LC_LOAD_DYLIB injector and dynamic x86_64 patcher for macOS WeChat 4.x.

Zero third-party dependencies, zero Dobby.
"""

import argparse
import re
import struct
import sys

FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_CODE_SIGNATURE = 0x1D
CPU_TYPE_X86_64 = 0x01000007


def iter_macho_slices(data: bytes):
    """Yield (slice_offset, slice_size, cputype) for fat or thin 64-bit Mach-O."""
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack(">I", data[4:8])[0]
        for i in range(nfat):
            cputype, _cpusub, off, size, _align = struct.unpack(
                ">IIIII", data[8 + i * 20 : 28 + i * 20]
            )
            yield off, size, cputype
    else:
        magic_le = struct.unpack("<I", data[:4])[0]
        if magic_le != MH_MAGIC_64:
            raise ValueError(f"Unsupported Mach-O magic: 0x{magic_le:08x}")
        cputype = struct.unpack("<I", data[4:8])[0]
        yield 0, len(data), cputype


def parse_macho64_layout(slice_bytes: bytes):
    """Parse segments and sections of a 64-bit Mach-O slice."""
    magic, _cputype, _cpusub, _ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack(
        "<IIIIIIII", slice_bytes[:32]
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O, got magic 0x{magic:08x}")

    pos = 32
    segs = []
    sects = {}
    min_sect_off = len(slice_bytes)
    existing_dylibs = []

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", slice_bytes[pos : pos + 8])
        if cmd == LC_SEGMENT_64:
            segname = slice_bytes[pos + 8 : pos + 24].rstrip(b"\x00").decode("ascii", "ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack(
                "<QQQQ", slice_bytes[pos + 24 : pos + 56]
            )
            nsects = struct.unpack("<I", slice_bytes[pos + 64 : pos + 68])[0]
            segs.append((segname, vmaddr, vmsize, fileoff, filesize))
            spos = pos + 72
            for _ in range(nsects):
                sname = slice_bytes[spos : spos + 16].rstrip(b"\x00").decode("ascii", "ignore")
                svma, ssize, soff = struct.unpack("<QQI", slice_bytes[spos + 32 : spos + 52])
                sects[(segname, sname)] = (svma, ssize, soff)
                if soff > 0 and soff < min_sect_off:
                    min_sect_off = soff
                spos += 80
        elif cmd == LC_LOAD_DYLIB:
            str_off = struct.unpack("<I", slice_bytes[pos + 8 : pos + 12])[0]
            raw = slice_bytes[pos + str_off : pos + cmdsize]
            existing_dylibs.append(raw.split(b"\x00", 1)[0].decode("utf-8", "ignore"))
        pos += cmdsize

    return {
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "end_of_cmds": 32 + sizeofcmds,
        "min_sect_off": min_sect_off,
        "segs": segs,
        "sects": sects,
        "dylibs": existing_dylibs,
    }


def inject_load_dylib(data: bytearray, dylib_path: str) -> bool:
    """Append LC_LOAD_DYLIB to every 64-bit slice in a fat or thin Mach-O binary."""
    path_bytes = dylib_path.encode("utf-8") + b"\x00"
    # LC_LOAD_DYLIB struct is 24 bytes header + padded path string (8-byte aligned)
    cmdsize = (24 + len(path_bytes) + 7) & ~7
    pad_len = cmdsize - 24 - len(path_bytes)
    load_cmd = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0, 0) + path_bytes + (b"\x00" * pad_len)

    modified = False
    for off, size, _cputype in list(iter_macho_slices(data)):
        slice_view = bytes(data[off : off + size])
        layout = parse_macho64_layout(slice_view)
        if dylib_path in layout["dylibs"]:
            continue

        end_cmds = layout["end_of_cmds"]
        free_space = layout["min_sect_off"] - end_cmds
        if free_space < cmdsize:
            raise RuntimeError(
                f"Not enough header padding in slice at 0x{off:x}: need {cmdsize}, have {free_space}"
            )
        if any(b != 0 for b in slice_view[end_cmds : end_cmds + cmdsize]):
            raise RuntimeError(f"Non-zero bytes in header padding at 0x{off + end_cmds:x}")

        data[off + end_cmds : off + end_cmds + cmdsize] = load_cmd
        struct.pack_into("<I", data, off + 16, layout["ncmds"] + 1)
        struct.pack_into("<I", data, off + 20, layout["sizeofcmds"] + cmdsize)
        modified = True

    return modified


def vma_to_file_offset(segs, vma: int) -> int:
    for _name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= vma < vmaddr + filesize:
            return fileoff + (vma - vmaddr)
    raise ValueError(f"VMA 0x{vma:x} not mapped in any file segment")


def find_x86_64_patches(slice_bytes: bytes):
    """Dynamically locate x86_64 function entry points for anti-recall and multi-open."""
    layout = parse_macho64_layout(slice_bytes)
    tvma, tsize, toff = layout["sects"][("__TEXT", "__text")]
    tb = slice_bytes[toff : toff + tsize]
    segs = layout["segs"]

    results = {}

    # 1. Locate isRevokeMsgType -> sysmsg dispatcher -> OnRevokeMsg
    is_revoke_vma = None
    has_dispatch_slot = False
    for m in re.finditer(b"\x48\xb8revokems", tb):
        idx = m.start()
        if idx >= 32:
            p = tb[idx - 32 : idx - 18]
            if (
                p[0:3] == b"\x48\x8b\x05"
                and p[7:14] == b"\x48\x85\xc0\x74\x02\xff\xe0"
            ):
                is_revoke_vma = tvma + idx - 32
                has_dispatch_slot = True
                break
            if tb[idx - 31 : idx - 28] == b"\x0f\xb6\x07":
                is_revoke_vma = tvma + idx - 31
                break

    if is_revoke_vma is not None:
        for m in re.finditer(rb"\xe8", tb):
            i = m.start()
            if i + 100 > tsize:
                continue
            rel = struct.unpack("<i", tb[i + 1 : i + 5])[0]
            if tvma + i + 5 + rel != is_revoke_vma:
                continue
            after = tb[i + 5 : i + 100]
            if after[:4] != b"\x84\xc0\x0f\x84":
                continue
            if after[8] == 0xBF and after[9] in (0x02, 0x03):
                continue
            calls = []
            for cm in re.finditer(rb"\xe8", after[8:90]):
                ci = i + 5 + 8 + cm.start()
                tgt = tvma + ci + 5 + struct.unpack("<i", tb[ci + 1 : ci + 5])[0]
                if tvma <= tgt < tvma + tsize:
                    calls.append(tgt)
            if len(calls) >= 4:
                on_revoke = calls[3]
                if not has_dispatch_slot:
                    results["OnRevokeMsg"] = on_revoke
                break

    # 2. Locate CheckSingleInstance & TryAcquireAppLock (lock.ini)
    str_off = slice_bytes.find(b"runningApplicationsWithBundleIdentifier:\x00")
    if str_off != -1 and ("__DATA", "__objc_selrefs") in layout["sects"]:
        str_vma = None
        for _n, v, _vs, f, fs in segs:
            if f <= str_off < f + fs:
                str_vma = v + (str_off - f)
                break
        if str_vma is not None:
            sel_vma, sel_size, sel_off = layout["sects"][("__DATA", "__objc_selrefs")]
            sel_idx = slice_bytes[sel_off : sel_off + sel_size].find(struct.pack("<Q", str_vma))
            if sel_idx != -1:
                selref_vma = sel_vma + sel_idx
                for m in re.finditer(rb"\x48\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", tb):
                    i = m.start()
                    if i + 7 > tsize:
                        continue
                    disp = struct.unpack("<i", tb[i + 3 : i + 7])[0]
                    if tvma + i + 7 + disp != selref_vma:
                        continue
                    # Look back up to 180 bytes for `xorl %edi, %edi; call rel32; testb %al, %al; je`
                    win_start = max(0, i - 180)
                    win = tb[win_start:i]
                    lock_m = re.search(rb"\x31\xff\xe8(....)\x84\xc0(?:\x0f\x84|\x74)", win)
                    if lock_m:
                        call_pos = win_start + lock_m.start() + 2
                        lock_rel = struct.unpack("<i", lock_m.group(1))[0]
                        lock_fn = tvma + call_pos + 5 + lock_rel
                        results["TryAcquireAppLock"] = lock_fn

                        # Walk back from call_pos to find function prologue (`push %rbp; mov %rsp, %rbp` or dispatch slot)
                        pro_win_start = max(0, call_pos - 64)
                        pro_win = tb[pro_win_start:call_pos]
                        pro_matches = list(re.finditer(rb"\x55\x48\x89\xe5", pro_win))
                        if pro_matches:
                            fn_start = tvma + pro_win_start + pro_matches[-1].start()
                            # If preceded by 14-byte dispatch slot, step back to dispatch slot
                            pre_idx = fn_start - tvma - 14
                            if (
                                pre_idx >= 0
                                and tb[pre_idx : pre_idx + 3] == b"\x48\x8b\x05"
                                and tb[pre_idx + 7 : pre_idx + 14] == b"\x48\x85\xc0\x74\x02\xff\xe0"
                            ):
                                fn_start -= 14
                            results["CheckSingleInstance"] = fn_start
                        break

    return layout, results


def patch_core_binary(data: bytearray, dry_run: bool = False):
    """Apply 3-byte `movb $1, %al; retq; nop` static patches on x86_64 slice."""
    x86_slice = None
    for off, size, cputype in iter_macho_slices(data):
        if cputype == CPU_TYPE_X86_64:
            x86_slice = (off, size)
            break
    if x86_slice is None:
        raise RuntimeError("No x86_64 slice found in binary")

    x86_off, x86_size = x86_slice
    slice_bytes = bytes(data[x86_off : x86_off + x86_size])
    layout, targets = find_x86_64_patches(slice_bytes)

    if not targets:
        print("[patch_wechat] No static patch targets found (or already using runtime dispatch slots).")
        return 0

    patched_count = 0
    for name, vma in targets.items():
        file_off = x86_off + vma_to_file_offset(layout["segs"], vma)
        orig = bytes(data[file_off : file_off + 4])
        if orig[:3] == b"\xb0\x01\xc3":
            print(f"[patch_wechat] {name} @ 0x{vma:x}: already patched")
            continue
        if orig != b"\x55\x48\x89\xe5" and orig[:3] != b"\x48\x8b\x05":
            print(f"[patch_wechat] {name} @ 0x{vma:x}: unexpected prologue {orig.hex()}, skipping")
            continue
        print(f"[patch_wechat] {name} @ 0x{vma:x} (file 0x{file_off:x}): {orig.hex()} -> b001c390")
        if not dry_run:
            data[file_off : file_off + 4] = b"\xb0\x01\xc3\x90"
            patched_count += 1

    return patched_count


def main():
    parser = argparse.ArgumentParser(description="WeChat 4.x x86_64 patcher & LC_LOAD_DYLIB injector")
    parser.add_argument("binary", help="Target Mach-O binary path")
    parser.add_argument("--inject", metavar="DYLIB_PATH", help="Inject LC_LOAD_DYLIB load command")
    parser.add_argument("--patch-core", action="store_true", help="Patch OnRevokeMsg & single-instance lock")
    parser.add_argument("--check", action="store_true", help="Dry-run inspection only (do not write)")
    parser.add_argument("-o", "--output", help="Output file path (default: modify in place)")
    args = parser.parse_args()

    with open(args.binary, "rb") as f:
        data = bytearray(f.read())

    changed = False
    if args.patch_core:
        count = patch_core_binary(data, dry_run=args.check)
        changed = changed or (count > 0)

    if args.inject:
        if args.check:
            for off, size, cputype in iter_macho_slices(data):
                layout = parse_macho64_layout(bytes(data[off : off + size]))
                present = args.inject in layout["dylibs"]
                print(f"[patch_wechat] slice cputype=0x{cputype:x}: injected={present}")
        else:
            if inject_load_dylib(data, args.inject):
                print(f"[patch_wechat] Injected LC_LOAD_DYLIB: {args.inject}")
                changed = True
            else:
                print(f"[patch_wechat] LC_LOAD_DYLIB already present: {args.inject}")

    if not args.check and (changed or args.output):
        out_path = args.output or args.binary
        with open(out_path, "wb") as f:
            f.write(data)
        print(f"[patch_wechat] Saved: {out_path}")


if __name__ == "__main__":
    main()
