#!/usr/bin/env python3
"""make-hvif-icon.py — writes a Haiku vector icon (HVIF) as an .rdef resource.

Haiku has no host-side HVIF tool, so this encodes the flat icon format
directly (Haiku's src/libs/icon/flat_icon/FlatIconFormat.h): solid and
vertical-gradient styles, closed polygon paths, one path per shape. Copy it
into the app's tools/ and replace build() with the app's design (64x64
grid). Here build() is PowerSnitch's icon: a blue shield with a green check.

Check the result on Haiku: Tracker must show it (a generic icon means it
didn't parse); see references/porting.md section 5.

    python3 tools/make-icon.py icon.rdef [preview.svg]

then replace the vector_icon resource at the end of EasyPaint.rdef with the
contents of icon.rdef.
"""
import math
import struct
import sys

STYLE_SOLID = 1
STYLE_GRADIENT = 2
GRADIENT_LINEAR = 0
GRADIENT_FLAG_TRANSFORM = 1 << 1
PATH_FLAG_CLOSED = 1 << 1
PATH_FLAG_NO_CURVES = 1 << 3
SHAPE_PATH_SOURCE = 10


def coord(value):
    if value == int(value) and -32 <= value <= 95:
        return bytes([int(value) + 32])
    fixed = int(round((value + 128.0) * 102.0))
    return bytes([0x80 | (fixed >> 8), fixed & 0xff])


def float24(value):
    if value == 0:
        return b"\0\0\0"
    bits = struct.unpack("<I", struct.pack("<f", value))[0]
    sign = bits >> 31
    exponent = ((bits >> 23) & 0xff) - 127 + 32
    mantissa = (bits & 0x7fffff) >> 6
    packed = (sign << 23) | (exponent << 17) | mantissa
    return bytes([packed >> 16, (packed >> 8) & 0xff, packed & 0xff])


def solid(r, g, b, a=255):
    return {"kind": "solid", "color": (r, g, b, a)}


def vertical_gradient(top, bottom, y0, y1):
    """A linear gradient from y0 (colour top) to y1 (colour bottom)."""
    return {"kind": "gradient", "stops": [(0, top), (255, bottom)],
            "y0": y0, "y1": y1}


def encode_style(style):
    if style["kind"] == "solid":
        return bytes([STYLE_SOLID]) + bytes(style["color"])
    # Gradient space runs from -64 to 64 along x; map it onto y0..y1.
    half = (style["y1"] - style["y0"]) / 128.0
    matrix = [0.0, half, -half, 0.0, 32.0, (style["y0"] + style["y1"]) / 2]
    out = bytes([STYLE_GRADIENT, GRADIENT_LINEAR, GRADIENT_FLAG_TRANSFORM,
                 len(style["stops"])])
    for value in matrix:
        out += float24(value)
    for offset, color in style["stops"]:
        out += bytes([offset]) + bytes(color)
    return out


def encode_path(points):
    assert 2 <= len(points) <= 255
    out = bytes([PATH_FLAG_CLOSED | PATH_FLAG_NO_CURVES, len(points)])
    for x, y in points:
        out += coord(round(x, 2)) + coord(round(y, 2))
    return out


def rounded_rect(left, top, right, bottom, radius, steps=6):
    points = []
    corners = [(right - radius, top + radius, -90),
               (right - radius, bottom - radius, 0),
               (left + radius, bottom - radius, 90),
               (left + radius, top + radius, 180)]
    for cx, cy, start in corners:
        for i in range(steps + 1):
            angle = math.radians(start + 90.0 * i / steps)
            points.append((cx + radius * math.cos(angle),
                           cy + radius * math.sin(angle)))
    return points


def quarter_ring(cx, cy, inner, outer, steps=14):
    """From straight up (angle 90) round to the right (angle 0)."""
    points = []
    for i in range(steps + 1):
        angle = math.radians(90 - 90.0 * i / steps)
        points.append((cx + outer * math.cos(angle),
                       cy - outer * math.sin(angle)))
    for i in range(steps + 1):
        angle = math.radians(90.0 * i / steps)
        points.append((cx + inner * math.cos(angle),
                       cy - inner * math.sin(angle)))
    return points


def rect(left, top, right, bottom):
    return [(left, top), (right, top), (right, bottom), (left, bottom)]


def shield(d, steps=10):
    """The shield, inset by d: a flat top with a raised middle, straight
    sides, and an elliptic point at the bottom."""
    points = [(32, 4 + d), (54 - d, 10 + d * 0.8), (54 - d, 30)]
    for i in range(1, steps + 1):
        t = math.radians(90.0 * i / steps)
        points.append((32 + (22 - d) * math.cos(t), 30 + (30 - d * 1.3) * math.sin(t)))
    for i in range(steps - 1, -1, -1):
        t = math.radians(90.0 * i / steps)
        points.append((32 - (22 - d) * math.cos(t), 30 + (30 - d * 1.3) * math.sin(t)))
    points.append((10 + d, 10 + d * 0.8))
    return points


def left_half(d, steps=10):
    points = [(32, 4 + d), (32, 60 - d * 1.3)]
    for i in range(steps - 1, -1, -1):
        t = math.radians(90.0 * i / steps)
        points.append((32 - (22 - d) * math.cos(t), 30 + (30 - d * 1.3) * math.sin(t)))
    points.append((10 + d, 10 + d * 0.8))
    return points


def thick_polyline(points, width):
    """The outline of a polyline drawn width wide, with mitred joints."""
    def normal(p, q):
        dx, dy = q[0] - p[0], q[1] - p[1]
        length = math.hypot(dx, dy)
        return (-dy / length, dx / length)
    half = width / 2
    left, right = [], []
    for i, p in enumerate(points):
        if i == 0:
            n = normal(p, points[1])
            m, scale = n, 1
        elif i == len(points) - 1:
            n = normal(points[i - 1], p)
            m, scale = n, 1
        else:
            n1, n2 = normal(points[i - 1], p), normal(p, points[i + 1])
            mx, my = n1[0] + n2[0], n1[1] + n2[1]
            length = math.hypot(mx, my)
            m = (mx / length, my / length)
            scale = 1 / max(0.3, m[0] * n1[0] + m[1] * n1[1])
        left.append((p[0] + m[0] * half * scale, p[1] + m[1] * half * scale))
        right.append((p[0] - m[0] * half * scale, p[1] - m[1] * half * scale))
    return left + right[::-1]


def build():
    """PowerSnitch: a blue shield with a green check, lit from the top left,
    a black outline round the silhouette (Haiku icon guidelines)."""
    styles = [
        solid(16, 30, 54),                                   # 0 outline
        vertical_gradient((112, 176, 244, 255),
                          (28, 80, 168, 255), 6, 58),        # 1 shield
        solid(255, 255, 255, 56),                            # 2 lit left half
        solid(22, 62, 14),                                   # 3 check outline
        vertical_gradient((168, 236, 104, 255),
                          (76, 170, 40, 255), 22, 46),       # 4 check
        solid(255, 255, 255, 120),                           # 5 top highlight
    ]
    check = [(18.5, 32.5), (28, 42), (46.5, 22.5)]
    shapes = [
        (0, shield(0)),
        (1, shield(1.6)),
        (2, left_half(1.6)),
        (5, [(32, 6.2), (51.6, 11.6), (51.6, 13.4), (32, 8.2), (12.4, 13.4), (12.4, 11.6)]),
        (3, thick_polyline(check, 10)),
        (4, thick_polyline(check, 6.6)),
    ]
    return styles, shapes


def encode(styles, shapes):
    out = b"ncif"
    out += bytes([len(styles)])
    for style in styles:
        out += encode_style(style)
    out += bytes([len(shapes)])
    for _, points in shapes:
        out += encode_path(points)
    out += bytes([len(shapes)])
    for index, (style, _) in enumerate(shapes):
        out += bytes([SHAPE_PATH_SOURCE, style, 1, index, 0])
    return out


def svg(styles, shapes):
    lines = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
             'width="256" height="256">', '<defs>']
    for index, style in enumerate(styles):
        if style["kind"] == "gradient":
            (o0, c0), (o1, c1) = style["stops"]
            lines.append(
                f'<linearGradient id="g{index}" gradientUnits="userSpaceOnUse"'
                f' x1="0" y1="{style["y0"]}" x2="0" y2="{style["y1"]}">'
                f'<stop offset="0" stop-color="rgb{c0[:3]}"/>'
                f'<stop offset="1" stop-color="rgb{c1[:3]}"/>'
                '</linearGradient>')
    lines.append('</defs>')
    for style_index, points in shapes:
        style = styles[style_index]
        if style["kind"] == "gradient":
            fill = f'url(#g{style_index})'
            opacity = 1
        else:
            fill = f'rgb{style["color"][:3]}'
            opacity = style["color"][3] / 255
        path = " ".join(f"{x:.2f},{y:.2f}" for x, y in points)
        lines.append(f'<polygon points="{path}" fill="{fill}" '
                     f'fill-opacity="{opacity:.2f}"/>')
    lines.append('</svg>')
    return "\n".join(lines)


def main():
    styles, shapes = build()
    data = encode(styles, shapes)
    hex_data = data.hex().upper()
    rows = [hex_data[i:i + 64] for i in range(0, len(hex_data), 64)]
    with open(sys.argv[1], "w") as rdef:
        rdef.write("// Generated by tools/make-icon.py; don't edit.\n")
        rdef.write("resource vector_icon {\n")
        for row in rows:
            rdef.write(f'\t$"{row}"\n')
        rdef.write("};\n")
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w") as preview:
            preview.write(svg(styles, shapes))
    print(f"{len(data)} bytes of HVIF")


if __name__ == "__main__":
    main()
