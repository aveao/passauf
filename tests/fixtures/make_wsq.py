#!/usr/bin/env python3
"""Make a WSQ image of a pattern that src/wsq.rs knows the pixels of.

A plain encoder after the FBI's IAFIS-IC-0110, written on its own rather than by turning
the decoder around, so that a mistake in one shows up against the other. Needs numpy.
"""

import heapq
import struct
import sys
from collections import Counter

import numpy as np

LOW = [0.85269867900940344, 0.37740285561265380, -0.11062440441842342,
       -0.02384946501938000, 0.03782845550699546]
HIGH = [0.78848561640566439, -0.41809227322221221, -0.04068941760955844,
        0.06453888262893845]


def pattern(width, height):
    y, x = np.mgrid[0:height, 0:width].astype(float)
    rings = np.cos(np.hypot(x - 50, y - 70) * 0.7)
    return np.floor(110 + 60 * rings + x / 2 - y / 4)


def analyse(signal, high_first):
    """Split the last axis into a low and a high half."""
    n = signal.shape[-1]
    padded = np.pad(signal, [(0, 0), (8, 8)], mode="reflect")

    def filtered(half, first):
        at = np.arange(first, n, 2) + 8
        out = half[0] * padded[:, at]
        for distance, tap in enumerate(half[1:], 1):
            out = out + tap * (padded[:, at - distance] + padded[:, at + distance])
        return out

    halves = [filtered(LOW, 0), filtered(HIGH, 1)]
    return halves[::-1] if high_first else halves


def split(area, high_columns_first=False, high_rows_first=False):
    """Top left, top right, bottom left, bottom right."""
    parts = []
    left, right = analyse(area, high_columns_first)
    for half in (left, right):
        top, bottom = analyse(half.T, high_rows_first)
        parts.append((top.T, bottom.T))
    return [parts[0][0], parts[1][0], parts[0][1], parts[1][1]]


def four(area, columns=False, rows=False):
    return split(area, columns, rows)


def sixteen(area, columns, rows):
    a, b, c, d = split(area, columns, rows)
    return four(a) + four(b, True) + four(c, False, True) + four(d, True, True)


def subbands(image):
    level1, right, below, _ = split(image)
    level2, right2, below2, corner = split(level1)
    level3, right3, below3, corner3 = split(level2)
    level4, *rest = split(level3)
    return (four(level4) + rest
            + four(right3, True) + four(below3, False, True) + four(corner3, True, True)
            + sixteen(right2, True, False) + sixteen(below2, False, True) + [corner]
            + four(right, True) + four(below, False, True))


def scaled(value, size):
    """The most digits that fit, after how many places the decimal point moves."""
    places = 0
    while places < 12 and round(value * 10 ** (places + 1)) < 256 ** size:
        places += 1
    return bytes([places]) + round(value * 10 ** places).to_bytes(size, "big")


def segment(marker, body):
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


def symbols(values):
    """Huffman symbols, each with the bits that go after it."""
    out, zeros = [], 0

    def flush(zeros):
        while zeros:
            run = min(zeros, 65535)
            if run <= 100:
                out.append((run, 0, 0))
            elif run <= 255:
                out.append((105, run, 8))
            else:
                out.append((106, run, 16))
            zeros -= run

    for value in values:
        if value == 0:
            zeros += 1
            continue
        flush(zeros)
        zeros = 0
        if -73 <= value <= 74:
            out.append((value + 180, 0, 0))
        else:
            wide = abs(value) > 255
            out.append(((103 if wide else 101) + (value < 0), abs(value), 16 if wide else 8))
    flush(zeros)
    return out


def huffman(counts):
    """Code lengths. One more symbol takes the code of only ones, which is not allowed."""
    heap = [(count, value, [value]) for value, count in counts.items()] + [(0, 999, [999])]
    heapq.heapify(heap)
    lengths = Counter()
    while len(heap) > 1:
        a, b = heapq.heappop(heap), heapq.heappop(heap)
        for value in a[2] + b[2]:
            lengths[value] += 1
        heapq.heappush(heap, (a[0] + b[0], min(a[1], b[1]), a[2] + b[2]))
    ordered = sorted(lengths, key=lambda value: (lengths[value], value))
    assert ordered.pop() == 999 and max(lengths.values()) <= 16
    codes, code, size = {}, 0, 0
    for value in ordered:
        code <<= lengths[value] - size
        size = lengths[value]
        codes[value] = (code, size)
        code += 1
    table = bytes(sum(lengths[v] == n for v in ordered) for n in range(1, 17)) + bytes(ordered)
    return codes, table


def coded(items, codes):
    bits = "".join(
        format(codes[symbol][0], f"0{codes[symbol][1]}b")
        + (format(extra, f"0{size}b") if size else "")
        for symbol, extra, size in items
    )
    bits += "1" * (-len(bits) % 8)
    data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    return data.replace(b"\xff", b"\xff\x00")


def main(path, width, height):
    image = pattern(width, height)
    shift = round(image.mean(), 2)
    scale = round(max(image.max() - shift, shift - image.min()) / 128, 4)
    bands = subbands((image - shift) / scale)
    assert len(bands) == 60

    bins, values = [], []
    for index, band in enumerate(bands):
        # One left out, as an encoder does with a subband that has next to nothing in it.
        if index == 59:
            bins.append((0.0, 0.0))
            values.append([])
            continue
        size = 2.0
        zero = 1.2 * size
        bins.append((size, zero))
        whole = np.floor((np.abs(band) - zero / 2) / size) + 1
        quantized = np.where(np.abs(band) > zero / 2, np.sign(band) * whole, 0)
        values.append(quantized.astype(int).ravel().tolist())
    bins += [(0.0, 0.0)] * 4

    blocks = [symbols(sum(values[a:b], [])) for a, b in ((0, 19), (19, 52), (52, 60))]
    counted = [Counter(item[0] for item in blocks[0]),
               Counter(item[0] for item in blocks[1] + blocks[2])]
    (first, first_table), (second, second_table) = map(huffman, counted)

    def half(taps):
        return b"".join(bytes([tap < 0]) + scaled(abs(tap), 4) for tap in taps)

    out = b"\xff\xa0"
    out += segment(0xA8, b"made by make_wsq.py")
    out += segment(0xA4, bytes([9, 7]) + half(LOW) + half(HIGH))
    out += segment(0xA5, scaled(0.44, 2)
                   + b"".join(scaled(a, 2) + scaled(b, 2) for a, b in bins))
    out += segment(0xA2, b"\x00\xff" + struct.pack(">HH", height, width)
                   + scaled(shift, 2) + scaled(scale, 2) + b"\x00\x00\x00")
    out += segment(0xA6, b"\x00" + first_table)
    out += segment(0xA3, b"\x00") + coded(blocks[0], first)
    out += segment(0xA6, b"\x01" + second_table)
    for block in blocks[1:]:
        out += segment(0xA3, b"\x01") + coded(block, second)
    out += b"\xff\xa1"
    with open(path, "wb") as file:
        file.write(out)
    print(len(out), "bytes, symbols", sorted(set(counted[0] + counted[1]))[:12])


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))
