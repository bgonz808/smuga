"""What the files setup would carry pack to, by Windows' own compressors
and by others, and whether Windows reads what another encoder wrote.

    python -I -B pack.py measure <folder of built programs>
    python -I -B pack.py read <blocks>     Windows' MSZIP on what zopfli_blocks.py wrote
    python -I -B pack.py lzms              Windows' LZMS on what wimlib wrote
    python -I -B pack.py others <folder>   what else packs the payload, by what is on this computer

`measure` leaves the four files end to end in built/payload.bin, for
the rest. `lzms` leaves Windows' own block, bare, in
built/payload.lzms-windows (for `wimlib.sh unpack`) and reads
built/payload.lzms-wimlib if `wimlib.sh` has left it. Windows only: the
compressors are those of cabinet.dll (the Compression API, in Windows
since 8).
"""

import bz2
import ctypes
import ctypes.wintypes as w
import hashlib
import lzma
import os
import platform
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
PAYLOAD = os.path.join(HERE, "built", "payload.bin")
CARRIED = ["smuga-service.exe", "smuga-tray.exe", "smuga.exe", "wireguard.dll"]

cab = ctypes.WinDLL("cabinet.dll", use_last_error=True)
SIZE, HANDLE = ctypes.c_size_t, ctypes.c_void_p
for name in ("CreateCompressor", "CreateDecompressor"):
    getattr(cab, name).argtypes = [w.DWORD, ctypes.c_void_p, ctypes.POINTER(HANDLE)]
cab.SetCompressorInformation.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, SIZE]
for name in ("Compress", "Decompress"):
    getattr(cab, name).argtypes = [HANDLE, ctypes.c_char_p, SIZE, ctypes.c_void_p, SIZE, ctypes.POINTER(SIZE)]

MSZIP, XPRESS, XPRESS_HUFF, LZMS = 2, 3, 4, 5
# Block mode: one call a block, nothing written around it, and the
# caller keeps each block's two lengths.
RAW = 1 << 29
BLOCK_SIZE = 1  # the setting's number, for SetCompressorInformation
MSZIP_BLOCK = 32768


def compressor(algorithm: int, block: int = 0) -> HANDLE:
    handle = HANDLE()
    if not cab.CreateCompressor(algorithm, None, ctypes.byref(handle)):
        raise ctypes.WinError(ctypes.get_last_error())
    if block:
        value = w.DWORD(block)
        if not cab.SetCompressorInformation(handle, BLOCK_SIZE, ctypes.byref(value), ctypes.sizeof(value)):
            raise ctypes.WinError(ctypes.get_last_error())
    return handle


def decompressor(algorithm: int) -> HANDLE:
    handle = HANDLE()
    if not cab.CreateDecompressor(algorithm, None, ctypes.byref(handle)):
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def compress(handle: HANDLE, data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data) + 65536)
    size = SIZE()
    if not cab.Compress(handle, data, len(data), out, len(out), ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    return out.raw[: size.value]


def decompress(handle: HANDLE, data: bytes, length: int) -> tuple[bytes | None, int]:
    """What `data` unpacks to, or None and Windows' error number."""
    out = ctypes.create_string_buffer(max(length, 1))
    size = SIZE()
    if not cab.Decompress(handle, data, len(data), out, length, ctypes.byref(size)):
        return None, ctypes.get_last_error()
    return out.raw[: size.value], 0


def raw_deflate(data: bytes, before: bytes = b"") -> bytes:
    """Plain deflate (RFC 1951) by zlib, free to point back into `before`."""
    writer = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=before) if before else zlib.compressobj(9, zlib.DEFLATED, -15)
    return writer.compress(data) + writer.flush()


def one_bit_changed(packed: bytes, places: int, unpack) -> str:
    """Change one bit, `places` times over, and count what the reader makes of it."""
    chooser = random.Random(1)
    refused = other = same = 0
    for _ in range(places):
        bad = bytearray(packed)
        bad[chooser.randrange(len(bad))] ^= 1 << chooser.randrange(8)
        result = unpack(bytes(bad))
        if result is None:
            refused += 1
        elif result:
            same += 1
        else:
            other += 1
    return f"refused {refused}; unpacked to something else with no error {other}; unpacked to the payload all the same {same}"


def measure(folder: str) -> None:
    files = [open(os.path.join(folder, name), "rb").read() for name in CARRIED]
    payload = b"".join(files)
    os.makedirs(os.path.dirname(PAYLOAD), exist_ok=True)
    with open(PAYLOAD, "wb") as file:
        file.write(payload)
    whole = 8 << 20  # a block longer than the payload: one block
    assert whole > len(payload)

    print(f"Windows {platform.version()}; the payload is {', '.join(CARRIED)}, end to end")
    print(f"{len(payload):>9}  as they are")
    for label, algorithm in (("XPRESS", XPRESS), ("XPRESS_HUFF", XPRESS_HUFF), ("MSZIP", MSZIP), ("LZMS, as it comes", LZMS)):
        packed = compress(compressor(algorithm), payload)
        back, _ = decompress(decompressor(algorithm), packed, len(payload))
        assert back == payload, label
        print(f"{len(packed):>9}  Windows {label}")
    each = [compress(compressor(LZMS, whole), data) for data in files]
    for data, packed in zip(files, each):
        assert decompress(decompressor(LZMS), packed, len(data))[0] == data
    print(f"{sum(map(len, each)):>9}  Windows LZMS, each file on its own, one block each")

    began = time.perf_counter()
    one = compress(compressor(LZMS, whole), payload)
    packing = time.perf_counter() - began
    began = time.perf_counter()
    back, _ = decompress(decompressor(LZMS), one, len(payload))
    unpacking = time.perf_counter() - began
    assert back == payload
    print(f"{len(one):>9}  Windows LZMS, one block (packed in {packing:.1f} s, unpacked in {unpacking * 1000:.0f} ms)")
    print(f"{len(zlib.compress(payload, 9)):>9}  zlib's best deflate, one stream")
    print(f"{len(lzma.compress(payload, preset=9 | lzma.PRESET_EXTREME)):>9}  LZMA (not in Windows; for scale)")
    print()
    again = compress(compressor(LZMS, whole), payload)
    print(f"LZMS, one block, packed twice: the same bytes both times: {again == one}; SHA-256 begins {hashlib.sha256(one).hexdigest()[:16]}")
    print("LZMS, one block, one bit changed, 400 places: " + one_bit_changed(one, 400, lambda bad: (lambda back: None if back is None else back == payload)(decompress(decompressor(LZMS), bad, len(payload))[0])))

    print()
    print("Is MSZIP plain deflate?")
    first, second = payload[0x1000 : 0x1000 + MSZIP_BLOCK], payload[0x1000 + MSZIP_BLOCK : 0x1000 + 2 * MSZIP_BLOCK]
    theirs = compress(compressor(MSZIP | RAW), first)
    print(f"  Windows' own block starts {theirs[:2]!r}; zlib reads the rest as plain deflate: {zlib.decompress(theirs[2:], -15) == first}")
    back, error = decompress(decompressor(MSZIP | RAW), b"CK" + raw_deflate(first), len(first))
    print(f"  zlib's plain deflate with 'CK' before it, read by Windows: {back == first} (error {error})")
    back, error = decompress(decompressor(MSZIP | RAW), raw_deflate(first), len(first))
    print(f"  the same without 'CK': {back == first} (error {error})")
    long = payload[0x1000 : 0x1000 + 200000]
    back, error = decompress(decompressor(MSZIP | RAW), b"CK" + raw_deflate(long), len(long))
    print(f"  one deflate stream of 200,000 bytes with 'CK': {back == long} (error {error})")
    reader = decompressor(MSZIP | RAW)
    one_back, _ = decompress(reader, b"CK" + raw_deflate(first), len(first))
    two_back, error = decompress(reader, b"CK" + raw_deflate(second, first), len(second))
    print(f"  a second block that points back into the first: {one_back == first and two_back == second} (error {error})")


def read_blocks(packed: bytes) -> bytes | None:
    """zopfli_blocks.py's file through Windows' MSZIP, a block a call."""
    reader, out, at = decompressor(MSZIP | RAW), [], 0
    while at < len(packed):
        length, size = struct.unpack_from("<II", packed, at)
        back, _ = decompress(reader, packed[at + 8 : at + 8 + size], length)
        if back is None:
            return None
        out.append(back)
        at += 8 + size
    return b"".join(out)


def read(blocks: str) -> None:
    payload = open(PAYLOAD, "rb").read()
    packed = open(blocks, "rb").read()
    began = time.perf_counter()
    back = read_blocks(packed)
    took = time.perf_counter() - began
    print(f"{len(packed)} bytes (each block's two lengths among them), read by Windows' MSZIP in {took * 1000:.0f} ms: the payload again: {back == payload}")
    print("one bit changed, 400 places: " + one_bit_changed(packed, 400, lambda bad: (lambda back: None if back is None else back == payload)(read_blocks(bad))))
    if back != payload:
        sys.exit(1)


def lzms() -> None:
    """Is a block by another LZMS encoder read by Windows? And is Windows' read by it?"""
    payload = open(PAYLOAD, "rb").read()
    whole = 8 << 20
    wrapped = compress(compressor(LZMS, whole), payload)
    bare = compress(compressor(LZMS | RAW, whole), payload)
    # Windows' ordinary stream is 24 bytes that hold the two lengths,
    # then the block's length in four, then the block.
    print(f"Windows' own block, bare: {len(bare)} bytes; it is the ordinary stream without its first 28 bytes: {bare == wrapped[28:]}")
    with open(os.path.join(HERE, "built", "payload.lzms-windows"), "wb") as file:
        file.write(bare)
    theirs_path = os.path.join(HERE, "built", "payload.lzms-wimlib")
    if not os.path.exists(theirs_path):
        print("built/payload.lzms-wimlib is not there (wimlib.sh)")
        return
    theirs = open(theirs_path, "rb").read()
    began = time.perf_counter()
    back, error = decompress(decompressor(LZMS | RAW), theirs, len(payload))
    took = time.perf_counter() - began
    print(f"wimlib's block, {len(theirs)} bytes ({len(bare) - len(theirs)} fewer), read bare by Windows in {took * 1000:.0f} ms: the payload again: {back == payload} (error {error})")
    inside = wrapped[:24] + struct.pack("<I", len(theirs)) + theirs
    back, error = decompress(decompressor(LZMS), inside, len(payload))
    print(f"the same inside Windows' ordinary stream ({len(inside)} bytes): the payload again: {back == payload} (error {error})")
    print("wimlib's block, one bit changed, 400 places: " + one_bit_changed(theirs, 400, lambda bad: (lambda back: None if back is None else back == payload)(decompress(decompressor(LZMS | RAW), bad, len(payload))[0])))
    if back != payload:
        sys.exit(1)


def by_msdelta(data: bytes) -> int | None:
    """Windows' delta code, given nothing to differ from; None if it does not come back the same."""
    library = ctypes.WinDLL("msdelta.dll", use_last_error=True)

    class Input(ctypes.Structure):
        _fields_ = [("start", ctypes.c_void_p), ("size", ctypes.c_size_t), ("editable", w.BOOL)]

    class Output(ctypes.Structure):
        _fields_ = [("start", ctypes.c_void_p), ("size", ctypes.c_size_t)]

    library.CreateDeltaB.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, Input, Input, Input, Input, Input, ctypes.POINTER(w.FILETIME), ctypes.c_uint, ctypes.POINTER(Output)]
    library.ApplyDeltaB.argtypes = [ctypes.c_int64, Input, Input, ctypes.POINTER(Output)]
    library.DeltaFree.argtypes = [ctypes.c_void_p]
    held = ctypes.create_string_buffer(data, len(data))
    nothing, target, out, when = Input(None, 0, False), Input(ctypes.cast(held, ctypes.c_void_p), len(data), False), Output(), w.FILETIME(0, 0)
    if not library.CreateDeltaB(1, 0, 0, nothing, target, nothing, nothing, nothing, ctypes.byref(when), 0, ctypes.byref(out)):
        return None
    packed = ctypes.string_at(out.start, out.size)
    library.DeltaFree(out.start)
    held = ctypes.create_string_buffer(packed, len(packed))
    back = Output()
    if not library.ApplyDeltaB(0, nothing, Input(ctypes.cast(held, ctypes.c_void_p), len(packed), False), ctypes.byref(back)):
        return None
    same = ctypes.string_at(back.start, back.size) == data
    library.DeltaFree(back.start)
    return len(packed) if same else None


def others() -> None:
    payload = open(PAYLOAD, "rb").read()
    strongest = {"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 1 << 23}

    def by_lzma(filters: list) -> int:
        return len(lzma.compress(payload, format=lzma.FORMAT_RAW, filters=filters))

    print("Read by Windows as it is:")
    print(f"{by_msdelta(payload) or 0:>9}  Windows' msdelta, from nothing")
    with tempfile.TemporaryDirectory() as folder:
        # The four files again, as files: a cabinet and a .7z hold files.
        at, paths = 0, []
        for name in CARRIED:
            size = os.path.getsize(os.path.join(sys.argv[2], name))
            paths.append(os.path.join(folder, name))
            with open(paths[-1], "wb") as file:
                file.write(payload[at : at + size])
            at += size
        assert at == len(payload), "the folder given is not the one the payload was made from"
        directives = os.path.join(folder, "p.ddf")
        with open(directives, "w") as file:
            file.write(f".Set CabinetNameTemplate=p.cab\n.Set DiskDirectoryTemplate={folder}\n.Set CompressionType=LZX\n.Set CompressionMemory=21\n"
                       ".Set MaxDiskSize=0\n.Set Cabinet=on\n.Set Compress=on\n.Set RptFileName=nul\n.Set InfFileName=nul\n" + "".join(f'"{path}"\n' for path in paths))
        subprocess.run([os.path.join(os.environ["SystemRoot"], "System32", "makecab.exe"), "/F", directives], capture_output=True, cwd=folder, check=True)
        print(f"{os.path.getsize(os.path.join(folder, 'p.cab')):>9}  Windows' makecab: a cabinet, LZX with its largest window (2 MB)")
        print("Not read by Windows; a reader would have to be carried:")
        seven = shutil.which("7z")
        for label, switches in (("7-Zip's .7z, strongest: its filter for programs, then LZMA2, one stream", ["-mx=9", "-ms=on", "-md=32m", "-mfb=273"]),
                                ("7-Zip's .7z, PPMd", ["-m0=PPMd:mem=256m:o=16", "-ms=on"])):
            if seven:
                out = os.path.join(folder, "o.7z")
                if os.path.exists(out):
                    os.remove(out)
                subprocess.run([seven, "a", "-t7z", *switches, out, *paths], capture_output=True, check=True)
                print(f"{os.path.getsize(out):>9}  {label}")
    print(f"{by_lzma([{'id': lzma.FILTER_X86}, strongest]):>9}  LZMA2, strongest, after the x86 filter (a bare stream)")
    print(f"{by_lzma([strongest]):>9}  LZMA2, strongest (a bare stream)")
    try:
        from compression import zstd  # Python 3.14 and later

        print(f"{len(zstd.compress(payload, level=22)):>9}  zstd, level 22")
    except ImportError:
        pass
    print(f"{len(bz2.compress(payload, 9)):>9}  bzip2")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "measure":
        measure(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "read":
        read(sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "lzms":
        lzms()
    elif len(sys.argv) == 3 and sys.argv[1] == "others":
        others()
    else:
        sys.exit(__doc__)
