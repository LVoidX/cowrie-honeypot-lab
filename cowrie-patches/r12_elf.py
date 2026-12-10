# lab realism patch: round 12b ELF execution (live alert 2026-12-10 22:28 UTC)
# An attacker scp'd a 512-byte static x86-64 "Hello, world!" ELF to /bin, ran it, got
# "cannot execute binary file: Exec format error" (impossible for a valid amd64 binary on an amd64 kernel),
# retried once and left = honeypot check.
#
# Running ./file or /path/file of an ELF the (amd64) kernel would accept now:
#  * x86-64 (and i386) ELF: the entry code is READ AS DATA by a tiny decoder that only understands
#    register loads (mov imm, xor/sub reg,reg, lea rip-relative) and the write/exit system calls. If the
#    program is just "write fixed bytes, exit", those bytes are printed and the exit code returned.
#    Nothing is ever executed natively or emulated beyond that (never run captured malware).
#  * anything else for x86 (real malware, dynamic binaries): prints nothing, exit 0 (as a daemonising
#    bot would look).
#  * other architectures (ARM, MIPS ... Mirai builds): unchanged, "Exec format error" is what a real amd64
#    box says.
# `bash file` / `sh file` with a binary keep bash's own "cannot execute binary file" (that is real bash).
from __future__ import annotations

import struct

from cowrie.shell import script as _script

commands: dict = {}

_MAX_STEPS = 400
_MAX_OUT = 65536


def _load_map(b: bytes, is64: bool):
    """[(vaddr, filesz, offset)] of PT_LOAD segments."""
    segs = []
    try:
        if is64:
            phoff, = struct.unpack_from("<Q", b, 32)
            phentsize, phnum = struct.unpack_from("<HH", b, 54)
            for i in range(min(phnum, 64)):
                o = phoff + i * phentsize
                p_type, _fl, off, vaddr, _pa, filesz = struct.unpack_from("<IIQQQQ", b, o)
                if p_type == 1:
                    segs.append((vaddr, filesz, off))
        else:
            phoff, = struct.unpack_from("<I", b, 28)
            phentsize, phnum = struct.unpack_from("<HH", b, 42)
            for i in range(min(phnum, 64)):
                o = phoff + i * phentsize
                p_type, off, vaddr, _pa, filesz = struct.unpack_from("<IIIII", b, o)
                if p_type == 1:
                    segs.append((vaddr, filesz, off))
    except struct.error:
        return []
    return segs


def _read(b, segs, addr, n):
    for vaddr, filesz, off in segs:
        if vaddr <= addr and addr + n <= vaddr + filesz:
            s = off + (addr - vaddr)
            return b[s:s + n] if s + n <= len(b) else None
    return None


def _read_upto(b, segs, addr, n):
    for vaddr, filesz, off in segs:
        if vaddr <= addr < vaddr + filesz:
            s = off + (addr - vaddr)
            return b[s:min(s + n, off + filesz, len(b))]
    return None


def static_output(b: bytes):
    """(output bytes, exit code) if the program only writes constant data and exits, else None."""
    is64 = b[4] == 2
    try:
        entry = struct.unpack_from("<Q" if is64 else "<I", b, 24)[0]
    except struct.error:
        return None
    segs = _load_map(b, is64)
    if not segs:
        return None
    code = _read(b, segs, entry, 1)
    if code is None:
        return None
    R = [0] * 16  # rax rcx rdx rbx rsp rbp rsi rdi r8..r15
    out = bytearray()
    pc = entry
    mask = (1 << 64) - 1
    for _ in range(_MAX_STEPS):
        ins = _read_upto(b, segs, pc, 15)
        if not ins or len(ins) < 2:
            ins = (ins or b"") + b"\x00"
        rex = 0
        i = 0
        if is64 and 0x40 <= ins[0] <= 0x4F:
            rex = ins[0]
            i = 1
        op = ins[i]
        rb = 8 if rex & 1 else 0
        rr = 8 if rex & 4 else 0
        w = bool(rex & 8)
        if 0xB8 <= op <= 0xBF:  # mov r, imm32/imm64
            r = (op - 0xB8) + rb
            if w:
                R[r] = struct.unpack_from("<Q", ins, i + 1)[0]
                pc += i + 9
            else:
                R[r] = struct.unpack_from("<I", ins, i + 1)[0]
                pc += i + 5
        elif op == 0xC7 and (ins[i + 1] & 0xF8) == 0xC0:  # mov r/m, imm32 (register form)
            r = (ins[i + 1] & 7) + rb
            v = struct.unpack_from("<i", ins, i + 2)[0]
            R[r] = (v & mask) if w else (v & 0xFFFFFFFF)
            pc += i + 6
        elif op in (0x31, 0x29, 0x33, 0x2B) and (ins[i + 1] & 0xC0) == 0xC0:  # xor/sub r, r (same reg only)
            m = ins[i + 1]
            a, c = (m & 7) + rb, ((m >> 3) & 7) + rr
            if a != c:
                return None
            R[a] = 0
            pc += i + 2
        elif op == 0x89 and (ins[i + 1] & 0xC0) == 0xC0:  # mov r, r
            m = ins[i + 1]
            R[(m & 7) + rb] = R[((m >> 3) & 7) + rr] & (mask if w else 0xFFFFFFFF)
            pc += i + 2
        elif op == 0x8D and is64 and (ins[i + 1] & 0xC7) == 0x05:  # lea r, [rip+disp32]
            r = ((ins[i + 1] >> 3) & 7) + rr
            disp = struct.unpack_from("<i", ins, i + 2)[0]
            pc += i + 6
            R[r] = (pc + disp) & mask
        elif op == 0x0F and ins[i + 1] == 0x05 and is64:  # syscall
            pc += i + 2
            nr = R[0]
            if nr == 1:  # write(fd, buf, len)
                fd, buf, ln = R[7], R[6], R[2]
                if ln > _MAX_OUT or fd not in (1, 2):
                    return None
                data = _read(b, segs, buf, ln)
                if data is None:
                    return None
                out += data
                R[0] = ln
            elif nr in (60, 231):  # exit / exit_group
                return bytes(out), R[7] & 0xFF
            else:
                return None
        elif op == 0xCD and ins[i + 1] == 0x80:  # int 0x80 (i386 ABI)
            pc += i + 2
            nr = R[0] & 0xFFFFFFFF
            if nr == 4:  # write(ebx, ecx, edx)
                fd, buf, ln = R[3], R[1], R[2]
                if ln > _MAX_OUT or fd not in (1, 2):
                    return None
                data = _read(b, segs, buf, ln)
                if data is None:
                    return None
                out += data
                R[0] = ln
            elif nr in (1, 252):
                return bytes(out), R[3] & 0xFF
            else:
                return None
        elif op == 0x90:  # nop
            pc += i + 1
        else:
            return None
    return None


def _x86_elf(contents: bytes):
    """'x86' for an x86-64 / i386 ELF executable the amd64 kernel would load, else None."""
    if len(contents) < 64 or contents[:4] != b"\x7fELF" or contents[5] != 1:
        return None
    try:
        e_type, e_machine = struct.unpack_from("<HH", contents, 16)
    except struct.error:
        return None
    if e_type not in (2, 3):  # EXEC / DYN
        return None
    if (contents[4] == 2 and e_machine == 0x3E) or (contents[4] == 1 and e_machine == 3):
        return "x86"
    return None


_orig_run_script_file = _script.run_script_file


def run_script_file(command, path, *, name, args, not_found_message, binary_message):
    # Only the kernel-exec path (./file, /path/file); `bash file` keeps bash's refusal.
    if type(command).__name__ == "Command_scriptcmd":
        try:
            contents = command.fs.file_contents(path)
        except Exception:
            contents = None
        if contents and _x86_elf(contents):
            res = None
            try:
                res = static_output(contents)
            except Exception:
                res = None
            if res is not None:
                data, code = res
                if data:
                    command.writeBytes(data)
                command.exit_code = code
            else:
                command.exit_code = 0
            return
    return _orig_run_script_file(
        command, path, name=name, args=args,
        not_found_message=not_found_message, binary_message=binary_message,
    )


def _install():
    import sys
    _script.run_script_file = run_script_file
    for modname in ("cowrie.shell.protocol", "cowrie.commands.bash"):
        m = sys.modules.get(modname)
        if m is not None and getattr(m, "run_script_file", None) is _orig_run_script_file:
            m.run_script_file = run_script_file


_install()
