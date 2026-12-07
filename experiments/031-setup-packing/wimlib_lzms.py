"""LZMS by wimlib's encoder, as one block, for Windows' decoder to read.

    python3 -I -B wimlib_lzms.py <libwim.so> pack <in> <out or -> <level>...
    python3 -I -B wimlib_lzms.py <libwim.so> unpack <block> <payload>
    python3 -I -B wimlib_lzms.py <libwim.so> orders <in> <name=bytes>...

`pack`: a line a level: level, bytes, seconds, and how the block's
SHA-256 begins (a level given twice shows the same bytes twice). Each result is unpacked
again by wimlib and compared before it counts; `out` gets the last
level's block, bare: no lengths, nothing around it (`pack.py lzms`
reads it on Windows).

`unpack`: wimlib's decoder on a bare block from elsewhere (Windows'
own, from `pack.py lzms`), against the payload it should give.

`orders`: the payload is the files named, end to end, each of the
length given. Every order of them is packed (level 100) and listed,
smallest first: the order is free, and the encoder has no setting left
to turn (its level only sets how long a match ends the search and
which kinds of match are tried; all are on from level 60).

For Linux: wimlib's own functions are called in its library (wimlib.sh
fetches Ubuntu's).
"""

import ctypes
import hashlib
import itertools
import sys
import time

LZMS = 3  # WIMLIB_COMPRESSION_TYPE_LZMS, wimlib.h
lib = ctypes.CDLL(sys.argv[1])
lib.wimlib_create_compressor.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_uint, ctypes.POINTER(ctypes.c_void_p)]
lib.wimlib_compress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
lib.wimlib_compress.restype = ctypes.c_size_t
lib.wimlib_free_compressor.argtypes = [ctypes.c_void_p]
lib.wimlib_create_decompressor.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
lib.wimlib_decompress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
lib.wimlib_get_version_string.restype = ctypes.c_char_p


def unpack(block: bytes, length: int) -> bytes | None:
    reader = ctypes.c_void_p()
    assert lib.wimlib_create_decompressor(LZMS, length, ctypes.byref(reader)) == 0
    out = ctypes.create_string_buffer(length)
    if lib.wimlib_decompress(block, len(block), out, length, reader) != 0:
        return None
    return out.raw


def pack(data: bytes, level: int) -> tuple[bytes, float]:
    writer = ctypes.c_void_p()
    code = lib.wimlib_create_compressor(LZMS, len(data), level, ctypes.byref(writer))
    assert code == 0, f"wimlib refused level {level}: {code}"
    out = ctypes.create_string_buffer(len(data))
    began = time.perf_counter()
    size = lib.wimlib_compress(data, len(data), out, len(data) - 1, writer)
    took = time.perf_counter() - began
    lib.wimlib_free_compressor(writer)
    assert size, "wimlib could not make it smaller"
    block = out.raw[:size]
    assert unpack(block, len(data)) == data, "wimlib does not read its own block"
    return block, took


def orders() -> None:
    data, parts, at = open(sys.argv[3], "rb").read(), {}, 0
    for word in sys.argv[4:]:
        name, _, size = word.partition("=")
        parts[name] = data[at : at + int(size)]
        at += int(size)
    assert at == len(data), "the lengths given do not add up to the payload"
    found = sorted((len(pack(b"".join(parts[name] for name in order), 100)[0]), order) for order in itertools.permutations(parts))
    as_given = next(size for size, order in found if list(order) == list(parts))
    for size, order in found:
        print(f"{size:>9}  {size - as_given:>+6}  {', '.join(order)}{'   (as the payload is)' if list(order) == list(parts) else ''}")


def main() -> None:
    mode = sys.argv[2]
    if mode == "orders":
        orders()
        return
    if mode == "unpack":
        block, payload = open(sys.argv[3], "rb").read(), open(sys.argv[4], "rb").read()
        print(f"wimlib {lib.wimlib_get_version_string().decode()} on a block of {len(block)} bytes: the payload again: {unpack(block, len(payload)) == payload}")
        return
    assert mode == "pack", __doc__
    data = open(sys.argv[3], "rb").read()
    print(f"wimlib {lib.wimlib_get_version_string().decode()}; {len(data)} bytes in, as one block")
    print("level      bytes  seconds  SHA-256 begins")
    block = b""
    for word in sys.argv[5:]:
        block, took = pack(data, int(word))
        print(f"{int(word):>5}  {len(block):>9}  {took:>7.1f}  {hashlib.sha256(block).hexdigest()[:16]}", flush=True)
    if sys.argv[4] != "-":
        with open(sys.argv[4], "wb") as file:
            file.write(block)


if __name__ == "__main__":
    main()
