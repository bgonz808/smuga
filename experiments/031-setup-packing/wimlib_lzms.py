"""LZMS by wimlib's encoder, as one block, for Windows' decoder to read.

    python3 -I -B wimlib_lzms.py <libwim.so> pack <in> <out or -> <level>...
    python3 -I -B wimlib_lzms.py <libwim.so> unpack <block> <payload>

`pack`: a line a level: level, bytes, seconds, and how the block's
SHA-256 begins (a level given twice shows the same bytes twice). Each result is unpacked
again by wimlib and compared before it counts; `out` gets the last
level's block, bare: no lengths, nothing around it (`pack.py lzms`
reads it on Windows).

`unpack`: wimlib's decoder on a bare block from elsewhere (Windows'
own, from `pack.py lzms`), against the payload it should give.

For Linux: wimlib's own functions are called in its library (wimlib.sh
fetches Ubuntu's).
"""

import ctypes
import hashlib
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


def main() -> None:
    mode = sys.argv[2]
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
        writer = ctypes.c_void_p()
        code = lib.wimlib_create_compressor(LZMS, len(data), int(word), ctypes.byref(writer))
        assert code == 0, f"wimlib refused level {word}: {code}"
        out = ctypes.create_string_buffer(len(data))
        began = time.perf_counter()
        size = lib.wimlib_compress(data, len(data), out, len(data) - 1, writer)
        took = time.perf_counter() - began
        lib.wimlib_free_compressor(writer)
        assert size, "wimlib could not make it smaller"
        block = out.raw[:size]
        assert unpack(block, len(data)) == data, "wimlib does not read its own block"
        print(f"{int(word):>5}  {size:>9}  {took:>7.1f}  {hashlib.sha256(block).hexdigest()[:16]}", flush=True)
    if sys.argv[4] != "-":
        with open(sys.argv[4], "wb") as file:
            file.write(block)


if __name__ == "__main__":
    main()
