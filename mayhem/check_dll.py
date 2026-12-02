#!/usr/bin/env python3
"""Check that exe_to_dll converted <input.exe> into a correct DLL <output.dll>.

Usage: check_dll.py <input.exe> <output.dll> <expected export name>...

Asserts, by parsing both PE files:
  * the output has IMAGE_FILE_DLL set (the input did not), same machine and image base;
  * the new entry point holds the "return TRUE" DllMain stub for the bitness
    (x86: mov eax,1; retn 0x0C   x64: mov eax,1; ret);
  * the export table names exactly the expected functions, and "Start" points at the
    ORIGINAL entry point of the input EXE;
  * the relocation directory is unchanged.
Prints one line per failed assertion and exits 1 if any failed.
"""
import struct
import sys

STUB32 = bytes([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00])
STUB64 = bytes([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])


class PE:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:2] != b"MZ":
            raise ValueError(f"{path}: no MZ header")
        nt = struct.unpack_from("<I", d, 0x3C)[0]
        if d[nt:nt + 4] != b"PE\0\0":
            raise ValueError(f"{path}: no PE signature")
        fh = nt + 4
        (self.machine, nsec, _, _, _, opt_size, self.characteristics) = struct.unpack_from("<HHIIIHH", d, fh)
        opt = fh + 20
        self.magic = struct.unpack_from("<H", d, opt)[0]
        self.is64 = self.magic == 0x20B
        self.entry = struct.unpack_from("<I", d, opt + 16)[0]
        if self.is64:
            self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
            dirs = opt + 112
        else:
            self.image_base = struct.unpack_from("<I", d, opt + 28)[0]
            dirs = opt + 96
        self.dirs = [struct.unpack_from("<II", d, dirs + 8 * i) for i in range(16)]
        sec = opt + opt_size
        self.sections = []
        for i in range(nsec):
            name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", d, sec + 40 * i)
            self.sections.append((name.rstrip(b"\0"), vsize, va, rsize, rptr))

    def off(self, rva):
        for _, vsize, va, rsize, rptr in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return rptr + (rva - va)
        raise ValueError(f"RVA {rva:#x} is in no section")

    def read(self, rva, n):
        o = self.off(rva)
        return self.data[o:o + n]

    def cstr(self, rva):
        o = self.off(rva)
        return self.data[o:self.data.index(b"\0", o)].decode()

    def exports(self):
        rva, size = self.dirs[0]
        if not rva:
            return {}
        (_, _, _, _, _name, base, nfuncs, nnames, afuncs, anames, aords) = struct.unpack_from(
            "<IIHHIIIIIII", self.data, self.off(rva))
        out = {}
        for i in range(nnames):
            name = self.cstr(struct.unpack("<I", self.read(anames + 4 * i, 4))[0])
            ordinal = struct.unpack("<H", self.read(aords + 2 * i, 2))[0]
            out[name] = struct.unpack("<I", self.read(afuncs + 4 * ordinal, 4))[0]
        return out


def main():
    src, dst, expected = sys.argv[1], sys.argv[2], sys.argv[3:]
    errors = []
    a, b = PE(src), PE(dst)

    def check(cond, msg):
        if not cond:
            errors.append(msg)

    check(not a.characteristics & 0x2000, "input already has IMAGE_FILE_DLL")
    check(b.characteristics & 0x2000, f"output lacks IMAGE_FILE_DLL ({b.characteristics:#x})")
    check(b.machine == a.machine, "machine changed")
    check(b.image_base == a.image_base, "image base changed")
    check(b.dirs[5] == a.dirs[5], f"relocation directory changed {a.dirs[5]} -> {b.dirs[5]}")
    stub = STUB64 if b.is64 else STUB32
    check(b.entry != a.entry, "entry point not moved to a DllMain stub")
    try:
        check(b.read(b.entry, len(stub)) == stub, f"no return-TRUE stub at the new entry point {b.entry:#x}")
    except ValueError as e:
        errors.append(str(e))
    try:
        exports = b.exports()
    except (ValueError, struct.error) as e:
        exports = {}
        errors.append(f"export table unreadable: {e}")
    check(sorted(exports) == sorted(expected), f"exports {sorted(exports)} != expected {sorted(expected)}")
    check(exports.get("Start") == a.entry, f"Start export {exports.get('Start')} != original entry {a.entry:#x}")
    for name, rva in a.exports().items():
        check(exports.get(name) == rva, f"export {name} moved: {rva:#x} -> {exports.get(name)}")

    for e in errors:
        print(f"FAIL {dst}: {e}")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
