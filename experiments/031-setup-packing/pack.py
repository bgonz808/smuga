"""What the files setup would carry pack to, by Windows' own compressors
and by others, and whether Windows reads what another encoder wrote.

    python -I -B pack.py measure <folder of built programs>
    python -I -B pack.py read <blocks>     Windows' MSZIP on what zopfli_blocks.py wrote

`measure` leaves the four files end to end in built/payload.bin, for
zopfli.sh and for `read`. Windows only: the compressors are those of
cabinet.dll (the Compression API, in Windows since 8).
"""

import ctypes
import ctypes.wintypes as w
import hashlib
import lzma
import os
import platform
import random
import struct
import sys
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


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "measure":
        measure(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "read":
        read(sys.argv[2])
    else:
        sys.exit(__doc__)
