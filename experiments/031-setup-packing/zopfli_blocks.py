"""Deflate by zopfli, cut as Windows' MSZIP reads it: 32 KB of input a
block, each block a whole deflate stream with 'CK' before it, free to
point back into the 32 KB before it.

    python3 -I -B zopfli_blocks.py <libzopfli.so.1> <in> at <iterations>... [nosplit]
    python3 -I -B zopfli_blocks.py <libzopfli.so.1> <in> write <out> <iterations>
    python3 -I -B zopfli_blocks.py <libzopfli.so.1> <in> knee <seconds> [percent]

`at`: a line for each count: iterations, bytes, how far under zlib's
best cut the same way, seconds by the clock, processor seconds.
`nosplit` stops zopfli cutting a block into smaller deflate blocks.

`write`: each block with its two lengths before it (unpacked, packed;
four bytes each), for `pack.py read`.

`knee`: the whole curve from one run. zopfli's iterations are the same
whatever the count asked for (the count only says where to stop), it
keeps the best so far, and it can be made to say what each iteration
came to. So one run at the most iterations that fit <seconds> on this
computer passes through every smaller count, and what each would have
given is read off it: no count between needs a run of its own. The
knee is the fewest iterations within <percent> (0.1 if not given) of
that run's result; it is then run for real, to hold the reading to
account. (What is read off leaves out zopfli's last step, a second try
at cutting each block: the real runs say how much that matters.)

A block needs only the input before it, not the packed blocks before
it, so the blocks are packed side by side, a core each. Each block is
read back by zlib before it counts. For Linux: zopfli's own function is
called in its library (zopfli.sh fetches Ubuntu's).
"""

import ctypes
import multiprocessing
import os
import re
import struct
import sys
import tempfile
import time
import zlib

BLOCK = 32768
lib, libc = ctypes.CDLL(sys.argv[1]), ctypes.CDLL(None)


class Options(ctypes.Structure):
    # ZopfliOptions, zopfli.h
    _fields_ = [(name, ctypes.c_int) for name in ("verbose", "verbose_more", "numiterations", "blocksplitting", "blocksplittinglast", "blocksplittingmax")]


# ZopfliDeflatePart packs in[start..end) and may point back into what
# lies before `start` (deflate.h). "2" is dynamic codes, "1" says the
# stream ends here.
lib.ZopfliDeflatePart.argtypes = [ctypes.POINTER(Options), ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)), ctypes.POINTER(ctypes.c_size_t)]
lib.ZopfliDeflatePart.restype = None
libc.free.argtypes = [ctypes.c_void_p]
libc.fflush.argtypes = [ctypes.c_void_p]

DATA = open(sys.argv[2], "rb").read()
STARTS = list(range(0, len(DATA), BLOCK))


def before(start: int) -> bytes:
    return DATA[max(0, start - BLOCK):start]


def one_block(task: tuple[int, int, int, bool]) -> tuple[bytes, float, list[list[int]]]:
    """A block packed; the processor seconds; and, if listened for, the
    bits each iteration came to, for each piece zopfli cut the block into."""
    start, iterations, split, listen = task
    end = min(len(DATA), start + BLOCK)
    options = Options()
    lib.ZopfliInitOptions(ctypes.byref(options))
    options.numiterations, options.blocksplitting, options.verbose_more = iterations, split, int(listen)
    bit, out, size = ctypes.c_ubyte(0), ctypes.POINTER(ctypes.c_ubyte)(), ctypes.c_size_t(0)
    said = b""
    began = time.process_time()
    if listen:
        # zopfli says it on the error stream ("Iteration 3: 81234 bit"),
        # which is pointed at a file of ours for the length of the call.
        with tempfile.TemporaryFile() as heard:
            kept = os.dup(2)
            os.dup2(heard.fileno(), 2)
            try:
                lib.ZopfliDeflatePart(ctypes.byref(options), 2, 1, DATA, start, end, ctypes.byref(bit), ctypes.byref(out), ctypes.byref(size))
            finally:
                libc.fflush(None)
                os.dup2(kept, 2)
                os.close(kept)
            heard.seek(0)
            said = heard.read()
    else:
        lib.ZopfliDeflatePart(ctypes.byref(options), 2, 1, DATA, start, end, ctypes.byref(bit), ctypes.byref(out), ctypes.byref(size))
    spent = time.process_time() - began
    block = ctypes.string_at(out, size.value)
    libc.free(out)
    reader = zlib.decompressobj(-15, zdict=before(start)) if start else zlib.decompressobj(-15)
    assert reader.decompress(block) + reader.flush() == DATA[start:end], f"zlib does not read the block at {start}"
    pieces: list[list[int]] = []
    for number, bits in re.findall(rb"Iteration (\d+): (\d+) bit", said):
        if int(number) == 0:
            pieces.append([])
        pieces[-1].append(int(bits))
    return b"CK" + block, spent, pieces


def by_zlib() -> int:
    total = 0
    for start in STARTS:
        writer = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=before(start)) if start else zlib.compressobj(9, zlib.DEFLATED, -15)
        total += 2 + len(writer.compress(DATA[start:start + BLOCK]) + writer.flush())
    return total


def pack(pool, iterations: int, split: int = 1, listen: bool = False):
    """The blocks, seconds by the clock, processor seconds, and what was heard."""
    began = time.perf_counter()
    done = pool.map(one_block, [(start, iterations, split, listen) for start in STARTS], chunksize=1)
    return [block for block, _, _ in done], time.perf_counter() - began, sum(spent for _, spent, _ in done), [pieces for _, _, pieces in done]


def line(iterations: int, size: int, plain: int, clock: str, note: str = "") -> None:
    print(f"{iterations:>10}  {size:>9}  {plain - size:>7} ({100 * (plain - size) / plain:.2f}%)  {clock:>9}  {note}", flush=True)


def read_off(heard: list[list[list[int]]], most: int) -> list[int]:
    """From one run of `most` iterations: the bytes each smaller count
    would have come to. Entry k-1 is for k iterations."""
    sizes = [0] * most
    for pieces in heard:
        bits = [0] * most
        for costs in pieces:
            assert len(costs) == most, f"zopfli said {len(costs)} iterations of {most}"
            best = costs[0]
            for k, cost in enumerate(costs):
                best = min(best, cost)
                bits[k] += best
        for k in range(most):
            sizes[k] += 2 + (bits[k] + 7) // 8
    return sizes


def knee(pool, plain: int, seconds: float, percent: float) -> None:
    # The clock against iterations is near a straight line. Two short
    # runs give it, and from it the count that should just fit.
    timed = {}
    for count in (1, 33):
        blocks, timed[count], _, _ = pack(pool, count, listen=True)
        line(count, sum(map(len, blocks)), plain, f"{timed[count]:.1f}", "run")
    each = (timed[33] - timed[1]) / 32
    most = max(34, int((seconds * 0.95 - timed[1]) / each))
    for _ in range(4):
        blocks, clock, _, heard = pack(pool, most, listen=True)
        if clock <= seconds:
            break
        most = int(most * seconds / clock * 0.95)
    else:
        sys.exit("no count fitted the time")
    real = sum(map(len, blocks))
    line(most, real, plain, f"{clock:.1f}", f"run: the most that fits {seconds:.0f} s")
    sizes = read_off(heard, most)
    each = (clock - timed[1]) / (most - 1)
    aim = sizes[-1] * (1 + percent / 100)
    found = next(k + 1 for k, size in enumerate(sizes) if size <= aim)
    print(f"read off that one run (its own last step left out: {sizes[-1] - real:+d} bytes at {most}):")
    shown = sorted({1, 2, 3, 5, 10, 15, 30, 60, 100, 200, 400, 800, 1600, found, most} & set(range(1, most + 1)))
    for k in shown:
        line(k, sizes[k - 1], plain, f"~{timed[1] + each * (k - 1):.1f}", "the knee" if k == found else "")
    blocks, clock, _, _ = pack(pool, found)
    line(found, sum(map(len, blocks)), plain, f"{clock:.1f}", f"run: the knee for real ({sum(map(len, blocks)) - real:+d} bytes against {most} iterations)")
    print(f"the knee: {found} iterations, the fewest within {percent}% of what {most} give; counts run: 4, of {most} read")


def main() -> None:
    mode = sys.argv[3]
    plain = by_zlib()
    with multiprocessing.get_context("fork").Pool() as pool:
        if mode == "write":
            blocks, clock, _, _ = pack(pool, int(sys.argv[5]))
            with open(sys.argv[4], "wb") as file:
                for start, block in zip(STARTS, blocks):
                    file.write(struct.pack("<II", min(len(DATA), start + BLOCK) - start, len(block)) + block)
            print(f"{sum(map(len, blocks))} bytes in {len(blocks)} blocks, {clock:.1f} s; with each block's two lengths: {sum(map(len, blocks)) + 8 * len(blocks)}")
            return
        print(f"{len(DATA)} bytes in; {len(STARTS)} blocks; zlib's best cut the same way: {plain}; {multiprocessing.cpu_count()} cores")
        print("iterations      bytes  under zlib's best    clock s")
        if mode == "at":
            split = 0 if sys.argv[-1] == "nosplit" else 1
            for word in sys.argv[4:]:
                if word != "nosplit":
                    blocks, clock, processor, _ = pack(pool, int(word), split)
                    line(int(word), sum(map(len, blocks)), plain, f"{clock:.1f}", f"processor {processor:.0f} s" + ("" if split else "; no cutting inside a block"))
            return
        assert mode == "knee", __doc__
        knee(pool, plain, float(sys.argv[4]), float(sys.argv[5]) if len(sys.argv) > 5 else 0.1)


if __name__ == "__main__":
    main()
