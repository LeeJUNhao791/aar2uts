#!/usr/bin/env python3
"""Self-contained offline demo for `aar2uts bridge-audit` (v0.6.1).

Executes the real `python -B -m aar2uts bridge-audit` CLI against the bundled
purely synthetic Android/UTS hybrid fixtures across:
  1. `examples/leaky-uts-bridge` (--out <new-dir> --format text) -> FAIL (exit 1)
     triggering BR101, BR102, BR201, BR202, BR301, BR302 (source + AAR bytecode)
     and emitting report.json, report.md, report.html, and bridge-audit.svg
  2. `examples/hardened-uts-bridge` (--format text) -> PASS (exit 0)
  3. Create-only overwrite refusal on existing `--out` -> UNABLE (exit 2, E_OUTPUT_EXISTS)

Optionally renders (pure Python 3.11+ stdlib only, zero external packages):
  - `docs/assets/bridge-audit-transcript.txt`
  - `docs/assets/bridge-audit-demo.svg`
  - `docs/assets/bridge-audit-demo.gif`
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aar2uts import __version__
from aar2uts.bridge_audit import BRIDGE_HTML_CSP
from aar2uts.harmony_audit import redact_text

# Minimal 5x7 uppercase/lowercase/symbol bitmap font (5 columns wide, 7 rows tall).
_FONT_5X7: dict[str, tuple[str, ...]] = {
    " ": ("00000", "00000", "00000", "00000", "00000", "00000", "00000"),
    "!": ("00100", "00100", "00100", "00100", "00100", "00000", "00100"),
    '"': ("01010", "01010", "00000", "00000", "00000", "00000", "00000"),
    "#": ("01010", "11111", "01010", "01010", "11111", "01010", "00000"),
    "$": ("00100", "01111", "10100", "01110", "00101", "11110", "00100"),
    "%": ("11001", "11010", "00010", "00100", "01000", "01011", "10011"),
    "&": ("01100", "10010", "10100", "01000", "10101", "10010", "01101"),
    "'": ("00100", "00100", "00000", "00000", "00000", "00000", "00000"),
    "(": ("00010", "00100", "01000", "01000", "01000", "00100", "00010"),
    ")": ("01000", "00100", "00010", "00010", "00010", "00100", "01000"),
    "*": ("00000", "00100", "10101", "01110", "10101", "00100", "00000"),
    "+": ("00000", "00100", "00100", "11111", "00100", "00100", "00000"),
    ",": ("00000", "00000", "00000", "00000", "00100", "00100", "01000"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
    ".": ("00000", "00000", "00000", "00000", "00000", "01100", "01100"),
    "/": ("00001", "00010", "00010", "00100", "01000", "01000", "10000"),
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00110", "01000", "10000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
    ":": ("00000", "01100", "01100", "00000", "01100", "01100", "00000"),
    ";": ("00000", "01100", "01100", "00000", "01100", "00100", "01000"),
    "<": ("00010", "00100", "01000", "10000", "01000", "00100", "00010"),
    "=": ("00000", "00000", "11111", "00000", "11111", "00000", "00000"),
    ">": ("01000", "00100", "00010", "00001", "00010", "00100", "01000"),
    "?": ("01110", "10001", "00001", "00110", "00100", "00000", "00100"),
    "@": ("01110", "10001", "10111", "10101", "10111", "10000", "01110"),
    "[": ("01110", "01000", "01000", "01000", "01000", "01000", "01110"),
    "\\": ("10000", "01000", "01000", "00100", "00010", "00010", "00001"),
    "]": ("01110", "00010", "00010", "00010", "00010", "00010", "01110"),
    "_": ("00000", "00000", "00000", "00000", "00000", "00000", "11111"),
    "`": ("01000", "00100", "00000", "00000", "00000", "00000", "00000"),
    "{": ("00010", "00100", "00100", "01000", "00100", "00100", "00010"),
    "|": ("00100", "00100", "00100", "00100", "00100", "00100", "00100"),
    "}": ("01000", "00100", "00100", "00010", "00100", "00100", "01000"),
    "~": ("00000", "01000", "10101", "00010", "00000", "00000", "00000"),
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11100", "10010", "10001", "10001", "10001", "10010", "11100"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01110", "10001", "10000", "10111", "10001", "10001", "01111"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "I": ("01110", "00100", "00100", "00100", "00100", "00100", "01110"),
    "J": ("00111", "00010", "00010", "00010", "10010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "O": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "11011", "10001"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "Y": ("10001", "10001", "01010", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
}


def _lzw_encode(indices: bytes, min_code_size: int = 3) -> bytes:
    """Pure-Python GIF LZW encoder."""
    clear_code = 1 << min_code_size
    eoi_code = clear_code + 1
    code_size = min_code_size + 1
    next_code = eoi_code + 1
    table: dict[bytes, int] = {bytes([i]): i for i in range(clear_code)}

    bit_buf = 0
    bit_count = 0
    out = bytearray()

    def emit(code: int) -> None:
        nonlocal bit_buf, bit_count
        bit_buf |= code << bit_count
        bit_count += code_size
        while bit_count >= 8:
            out.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_count -= 8

    emit(clear_code)
    if indices:
        w = bytes([indices[0]])
        for b in indices[1:]:
            k = bytes([b])
            wk = w + k
            if wk in table:
                w = wk
            else:
                emit(table[w])
                if next_code < 4096:
                    table[wk] = next_code
                    next_code += 1
                    if next_code == (1 << code_size) and code_size < 12:
                        code_size += 1
                else:
                    emit(clear_code)
                    table = {bytes([i]): i for i in range(clear_code)}
                    code_size = min_code_size + 1
                    next_code = eoi_code + 1
                w = k
        emit(table[w])
    emit(eoi_code)
    if bit_count > 0:
        out.append(bit_buf & 0xFF)

    subblocks = bytearray()
    for i in range(0, len(out), 255):
        chunk = out[i : i + 255]
        subblocks.append(len(chunk))
        subblocks.extend(chunk)
    subblocks.append(0)
    return bytes([min_code_size]) + bytes(subblocks)


def _render_terminal_frame(
    lines: list[tuple[int, str]],
    *,
    width: int = 760,
    height: int = 396,
    title: str = "aar2uts bridge-audit  (offline static gate)",
) -> bytes:
    """Render one indexed-color terminal frame (palette indices 0..7)."""
    px = bytearray([0] * (width * height))

    def fill_rect(x0: int, y0: int, x1: int, y1: int, color: int) -> None:
        for y in range(max(0, y0), min(height, y1)):
            row = y * width
            px[row + max(0, x0) : row + min(width, x1)] = bytes([color]) * max(
                0, min(width, x1) - max(0, x0)
            )

    def draw_text(x: int, y: int, text: str, color: int, scale: int = 1) -> None:
        cx = x
        for ch in text:
            glyph = _FONT_5X7.get(ch.upper(), _FONT_5X7[" "])
            if cx + 6 * scale >= width - 12:
                break
            for r, row_bits in enumerate(glyph):
                for c, bit in enumerate(row_bits):
                    if bit == "1":
                        fill_rect(
                            cx + c * scale,
                            y + r * scale,
                            cx + (c + 1) * scale,
                            y + (r + 1) * scale,
                            color,
                        )
            cx += 6 * scale

    # Outer border + dark terminal background + title bar
    fill_rect(0, 0, width, height, 1)
    fill_rect(2, 2, width - 2, height - 2, 0)
    fill_rect(2, 2, width - 2, 34, 1)
    # Traffic-light dots
    fill_rect(14, 12, 26, 24, 4)  # red
    fill_rect(34, 12, 46, 24, 5)  # amber
    fill_rect(54, 12, 66, 24, 3)  # green
    draw_text(84, 13, title, 7, scale=1)

    y = 48
    for color, text in lines:
        draw_text(18, y, text[:118], color, scale=1)
        y += 14
        if y > height - 18:
            break
    return bytes(px)


def _write_animated_gif(out_path: Path, frames: list[tuple[bytes, int]], width: int, height: int) -> None:
    """Write a looping GIF89a with an 8-color terminal palette."""
    palette = [
        (15, 23, 42),     # 0 bg slate-900
        (30, 41, 59),     # 1 titlebar slate-800
        (226, 232, 240),  # 2 default light text
        (74, 222, 128),   # 3 green pass
        (248, 113, 113),  # 4 red fail
        (251, 191, 36),   # 5 amber warn
        (56, 189, 248),   # 6 cyan command
        (148, 163, 184),  # 7 muted slate-400
    ]
    gct = bytearray()
    for r, g, b in palette:
        gct.extend((r, g, b))

    buf = bytearray()
    buf.extend(b"GIF89a")
    buf.extend(struct.pack("<HHBBB", width, height, 0xF2, 0, 0))  # 2^(2+1)=8 colors
    buf.extend(gct)
    # NETSCAPE2.0 infinite loop
    buf.extend(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00")
    for pixels, delay_cs in frames:
        buf.extend(struct.pack("<BBBBHB", 0x21, 0xF9, 4, 0x04, delay_cs, 0))
        buf.append(0x00)
        buf.extend(struct.pack("<BHHHHB", 0x2C, 0, 0, width, height, 0))
        buf.extend(_lzw_encode(pixels, min_code_size=3))
    buf.append(0x3B)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(buf))


def _render_demo_svg(counts: dict[str, int]) -> str:
    return (
        "<svg xmlns='http://www.w3.org/2000/svg' width='980' height='510' viewBox='0 0 980 510' role='img' "
        "aria-labelledby='title desc'>"
        f"<title id='title'>aar2uts v{__version__}: bridge-audit Static Security &amp; Compliance Gate</title>"
        "<desc id='desc'>Offline Python 3.11+ standard-library static audit for Android WebView JavascriptInterface, "
        "Intent/DeepLink redirection, and uni-app H5 to UTS native bridges across BR101-BR302.</desc>"
        "<defs>"
        "<marker id='arrow' viewBox='0 0 10 10' refX='8' refY='5' markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        "<path d='M 0 1 L 10 5 L 0 9 z' fill='#334e68'/></marker>"
        "<marker id='arrow-red' viewBox='0 0 10 10' refX='8' refY='5' markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        "<path d='M 0 1 L 10 5 L 0 9 z' fill='#b91c1c'/></marker>"
        "<marker id='arrow-teal' viewBox='0 0 10 10' refX='8' refY='5' markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        "<path d='M 0 1 L 10 5 L 0 9 z' fill='#0f766e'/></marker>"
        "</defs>"
        "<rect width='980' height='510' fill='#f4f7fb' rx='12'/>"
        "<text x='32' y='40' font-family='Segoe UI, -apple-system, sans-serif' font-size='22' font-weight='700' fill='#102a43'>"
        "aar2uts bridge-audit | WebView, DeepLink &amp; H5&lt;-&gt;UTS Security Gate</text>"
        f"<text x='32' y='64' font-family='Segoe UI, sans-serif' font-size='13' fill='#486581'>"
        f"v{__version__} · Pure Python 3.11+ Stdlib · 100% Offline · Read-Only · Symlink-Safe · Auto-Redacted · Exit 0/1/2</text>"
        # Column 1: Scanned Inputs
        "<g transform='translate(32 90)'>"
        "<rect width='236' height='352' rx='10' fill='#ffffff' stroke='#bcccdc' stroke-width='1.5'/>"
        "<rect width='236' height='38' rx='10' fill='#102a43'/><rect y='26' width='236' height='12' fill='#102a43'/>"
        "<text x='14' y='24' font-family='Segoe UI, sans-serif' font-size='13.5' font-weight='700' fill='#ffffff'>1. Read-Only Inputs</text>"
        "<g transform='translate(14 54)'><rect width='208' height='78' rx='6' fill='#fef2f2' stroke='#fecaca'/>"
        "<text x='12' y='21' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#991b1b'>.kt / .java / .aar / .jar</text>"
        "<text x='12' y='39' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>WebSettings, SslErrorHandler,</text>"
        "<text x='12' y='55' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>@JavascriptInterface bytecode</text>"
        "<text x='12' y='69' font-family='Segoe UI, sans-serif' font-size='10.2' fill='#991b1b'>RuntimeVisibleAnnotations scan</text></g>"
        "<g transform='translate(14 144)'><rect width='208' height='78' rx='6' fill='#fff7ed' stroke='#fed7aa'/>"
        "<text x='12' y='21' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#9a3412'>AndroidManifest.xml</text>"
        "<text x='12' y='39' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>DeepLink autoVerify, exported</text>"
        "<text x='12' y='55' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>components, usesCleartextTraffic,</text>"
        "<text x='12' y='69' font-family='Segoe UI, sans-serif' font-size='10.2' fill='#9a3412'>Intent.parseUri / ParcelableExtra</text></g>"
        "<g transform='translate(14 234)'><rect width='208' height='78' rx='6' fill='#f0fdfa' stroke='#99f6e4'/>"
        "<text x='12' y='21' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#115e59'>utssdk/ &amp; config.json</text>"
        "<text x='12' y='39' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>IMEI/OAID/MAC/ANDROID_ID,</text>"
        "<text x='12' y='55' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>../ traversal, Class.forName,</text>"
        "<text x='12' y='69' font-family='Segoe UI, sans-serif' font-size='10.2' fill='#115e59'>over-broad permission audit</text></g>"
        "<text x='14' y='334' font-family='Consolas, monospace' font-size='10.6' fill='#486581'>--format text|json|markdown|html</text>"
        "</g>"
        "<line x1='268' y1='266' x2='314' y2='266' stroke='#334e68' stroke-width='2' marker-end='url(#arrow)'/>"
        # Column 2: BR1xx-BR3xx Rules
        "<g transform='translate(318 90)'>"
        "<rect width='290' height='352' rx='10' fill='#ffffff' stroke='#fca5a5' stroke-width='1.8'/>"
        "<rect width='290' height='38' rx='10' fill='#991b1b'/><rect y='26' width='290' height='12' fill='#991b1b'/>"
        "<text x='14' y='24' font-family='Segoe UI, sans-serif' font-size='13.5' font-weight='700' fill='#ffffff'>2. BR1xx – BR3xx Security Gate</text>"
        f"<text x='16' y='64' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#991b1b'>BR101 · WebView/SSL ({counts['BR101']})</text>"
        "<text x='16' y='81' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>FileURLs, MixedContent, SSL proceed()</text>"
        "<line x1='16' y1='93' x2='274' y2='93' stroke='#e2e8f0'/>"
        f"<text x='16' y='113' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#991b1b'>BR102 · @JavascriptInterface ({counts['BR102']})</text>"
        "<text x='16' y='130' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>exec/File/Prefs/Clipboard + AAR scan</text>"
        "<line x1='16' y1='142' x2='274' y2='142' stroke='#e2e8f0'/>"
        f"<text x='16' y='162' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#9a3412'>BR201 · Intent Redirection ({counts['BR201']})</text>"
        "<text x='16' y='179' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>parseUri / ParcelableExtra -&gt; start*</text>"
        "<line x1='16' y1='191' x2='274' y2='191' stroke='#e2e8f0'/>"
        f"<text x='16' y='211' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#9a3412'>BR202 · DeepLink / Exported ({counts['BR202']})</text>"
        "<text x='16' y='228' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>Missing autoVerify or permission guard</text>"
        "<line x1='16' y1='240' x2='274' y2='240' stroke='#e2e8f0'/>"
        f"<text x='16' y='260' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#0f766e'>BR301 · H5&lt;-&gt;UTS Bridge ({counts['BR301']})</text>"
        "<text x='16' y='277' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>IDs, path traversal, unguarded reflect</text>"
        "<line x1='16' y1='289' x2='274' y2='289' stroke='#e2e8f0'/>"
        f"<text x='16' y='309' font-family='Consolas, monospace' font-size='12' font-weight='700' fill='#0f766e'>BR302 · Config / Perms ({counts['BR302']})</text>"
        "<text x='16' y='326' font-family='Segoe UI, sans-serif' font-size='11.2' fill='#334155'>Over-broad perms &amp; cleartext HTTP</text>"
        "</g>"
        "<path d='M 608 156 L 648 156' fill='none' stroke='#b91c1c' stroke-width='2' marker-end='url(#arrow-red)'/>"
        "<path d='M 608 296 L 648 296' fill='none' stroke='#0f766e' stroke-width='2' marker-end='url(#arrow-teal)'/>"
        # Column 3a: Exit Gate
        "<g transform='translate(652 90)'>"
        "<rect width='296' height='132' rx='10' fill='#ffffff' stroke='#86efac' stroke-width='1.6'/>"
        "<rect width='296' height='32' rx='10' fill='#0f766e'/><rect y='20' width='296' height='12' fill='#0f766e'/>"
        "<text x='14' y='21' font-family='Segoe UI, sans-serif' font-size='13' font-weight='700' fill='#ffffff'>3a. Strict 3-State Exit Gate</text>"
        "<text x='14' y='56' font-family='Consolas, monospace' font-size='11.2' fill='#166534'>0: PASS (hardened-uts-bridge = 0 hits)</text>"
        "<text x='14' y='78' font-family='Consolas, monospace' font-size='11.2' fill='#991b1b'>1: BLOCKED (BR101-BR302 findings)</text>"
        "<text x='14' y='100' font-family='Consolas, monospace' font-size='11.2' fill='#92400e'>2: UNABLE (symlink / bad dir / exists)</text>"
        "<text x='14' y='120' font-family='Segoe UI, sans-serif' font-size='10.5' fill='#486581'>Counts above from synthetic leaky fixture</text>"
        "</g>"
        # Column 3b: Create-Only Artifacts
        "<g transform='translate(652 240)'>"
        "<rect width='296' height='202' rx='10' fill='#ffffff' stroke='#cbd5e1' stroke-width='1.6'/>"
        "<rect width='296' height='32' rx='10' fill='#1e293b'/><rect y='20' width='296' height='12' fill='#1e293b'/>"
        "<text x='14' y='21' font-family='Segoe UI, sans-serif' font-size='13' font-weight='700' fill='#ffffff'>3b. Create-Only --out Bundle</text>"
        "<text x='16' y='58' font-family='Consolas, monospace' font-size='11.5' font-weight='700' fill='#0f172a'>report.json</text>"
        "<text x='16' y='74' font-family='Segoe UI, sans-serif' font-size='10.8' fill='#475569'>Redacted machine-readable verdict</text>"
        "<text x='16' y='98' font-family='Consolas, monospace' font-size='11.5' font-weight='700' fill='#0f172a'>report.md</text>"
        "<text x='16' y='114' font-family='Segoe UI, sans-serif' font-size='10.8' fill='#475569'>PR-ready findings summary table</text>"
        "<text x='16' y='138' font-family='Consolas, monospace' font-size='11.5' font-weight='700' fill='#0f172a'>report.html</text>"
        "<text x='16' y='154' font-family='Segoe UI, sans-serif' font-size='10.8' fill='#475569'>Zero-script CSP + inline SVG card</text>"
        "<text x='16' y='178' font-family='Consolas, monospace' font-size='11.5' font-weight='700' fill='#0f172a'>bridge-audit.svg</text>"
        "<text x='16' y='194' font-family='Segoe UI, sans-serif' font-size='10.8' fill='#475569'>Standalone attack surface card</text>"
        "</g>"
        "<text x='32' y='476' font-family='Segoe UI, sans-serif' font-size='11.5' fill='#64748b'>"
        "Honest scope: static offline gate only; complements HBuilderX build checks and physical Android device testing.</text>"
        "</svg>\n"
    )


def _run_bridge_cli(args: list[str], tmp_root: Path) -> tuple[int, str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{existing}" if existing else str(ROOT)
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", "bridge-audit", *args],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
    )

    def _clean(text: str) -> str:
        out = redact_text(text)
        candidates = {
            str(tmp_root),
            tmp_root.as_posix(),
            str(tmp_root).replace("\\", "\\\\"),
            redact_text(str(tmp_root)),
            redact_text(tmp_root.as_posix()),
            redact_text(str(tmp_root)).replace("\\", "\\\\"),
        }
        for needle in sorted(candidates, key=len, reverse=True):
            if needle:
                out = out.replace(needle, "<DEMO_TMP>")
        out = out.replace("<DEMO_TMP>\\\\", "<DEMO_TMP>/").replace("<DEMO_TMP>\\", "<DEMO_TMP>/")
        return redact_text(out).strip()

    return proc.returncode, _clean(proc.stdout), _clean(proc.stderr)


def run_demo(*, write_assets: bool = False) -> str:
    leaky_dir = ROOT / "examples" / "leaky-uts-bridge"
    clean_dir = ROOT / "examples" / "hardened-uts-bridge"
    sections: list[str] = []
    rule_counts: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="aar2uts-bridge-demo-") as tmp:
        root = Path(tmp)
        out_dir = root / "bridge-report-out"

        # Scenario 1: leaky fixture -> exit 1
        code1, out1, err1 = _run_bridge_cli(
            [str(leaky_dir), "--out", str(out_dir), "--format", "text"],
            root,
        )
        assert code1 == 1 and not err1, (code1, out1, err1)
        for rule in ("BR101", "BR102", "BR201", "BR202", "BR301", "BR302"):
            assert f"[{rule}]" in out1, f"Missing [{rule}] in demo output:\n{out1}"
        for fname in ("report.json", "report.md", "report.html", "bridge-audit.svg"):
            assert (out_dir / fname).is_file(), f"Missing emitted artifact {fname}"
        html_text = (out_dir / "report.html").read_text(encoding="utf-8")
        assert BRIDGE_HTML_CSP in html_text
        assert "<script" not in html_text.lower()
        assert "<svg" in html_text

        import json

        data = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
        rule_counts = dict(data["summary"]["by_rule"])
        sections.append(
            "$ python -m aar2uts bridge-audit examples/leaky-uts-bridge --out bridge-report-out\n"
            f"{out1}\n"
            f"[exit_code={code1}]"
        )

        # Scenario 2: hardened fixture -> exit 0
        code2, out2, err2 = _run_bridge_cli([str(clean_dir), "--format", "text"], root)
        assert code2 == 0 and not err2, (code2, out2, err2)
        sections.append(
            "$ python -m aar2uts bridge-audit examples/hardened-uts-bridge\n"
            f"{out2}\n"
            f"[exit_code={code2}]"
        )

        # Scenario 3: create-only overwrite refusal -> exit 2
        code3, out3, err3 = _run_bridge_cli([str(leaky_dir), "--out", str(out_dir)], root)
        assert code3 == 2 and not out3 and "E_OUTPUT_EXISTS" in err3, (code3, out3, err3)
        sections.append(
            "$ python -m aar2uts bridge-audit examples/leaky-uts-bridge --out bridge-report-out\n"
            f"{err3}\n"
            f"[exit_code={code3}]"
        )

    header = (
        f"# aar2uts v{__version__} — Offline Bridge Security Gate Demo Transcript\n"
        "# Generated verbatim from synthetic offline fixtures (examples/leaky-uts-bridge & examples/hardened-uts-bridge).\n"
    )
    transcript = header + "\n" + ("\n\n" + "=" * 78 + "\n\n").join(sections) + "\n"

    if write_assets:
        assets_dir = ROOT / "docs" / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        (assets_dir / "bridge-audit-transcript.txt").write_text(transcript, encoding="utf-8", newline="\n")
        (assets_dir / "bridge-audit-demo.svg").write_text(
            _render_demo_svg(rule_counts), encoding="utf-8", newline="\n"
        )

        leaky_lines = [l for l in out1.splitlines() if l.strip()]
        clean_lines = [l for l in out2.splitlines() if l.strip()]
        refusal_lines = [l for l in err3.splitlines() if l.strip()]

        f1 = _render_terminal_frame(
            [
                (6, "$ python -m aar2uts bridge-audit examples/leaky-uts-bridge --out out"),
                (7, ""),
                (2, f"aar2uts {__version__} | WebView, DeepLink & H5<->UTS Bridge Security Gate"),
                (4, "Verdict: FAIL (status=fail, exit_code=1)"),
                (5, f"BR101={rule_counts['BR101']} BR102={rule_counts['BR102']} BR201={rule_counts['BR201']} "
                    f"BR202={rule_counts['BR202']} BR301={rule_counts['BR301']} BR302={rule_counts['BR302']}"),
                (7, ""),
                (4, "  [BR101][HIGH] WebView fileURLs / MixedContent / SSL proceed()"),
                (4, "  [BR102][HIGH] @JavascriptInterface Runtime.exec + AAR bytecode"),
                (5, "  [BR201][HIGH] Intent.parseUri -> startActivity (no sanitize)"),
                (5, "  [BR202][HIGH] HTTPS DeepLink missing autoVerify + exported recv"),
                (5, "  [BR301][HIGH] UTS IMEI/OAID + ../ traversal + Class.forName"),
                (5, "  [BR302][HIGH] MANAGE_EXTERNAL_STORAGE + cleartext traffic"),
                (7, ""),
                (2, "Reports Emitted: report.json, report.md, report.html, bridge-audit.svg"),
                (4, "[exit_code=1]"),
            ],
            title="aar2uts bridge-audit  [1/3 leaky fixture]",
        )
        f2 = _render_terminal_frame(
            [
                (6, "$ python -m aar2uts bridge-audit examples/hardened-uts-bridge"),
                (7, ""),
                (2, clean_lines[0] if len(clean_lines) > 0 else ""),
                (3, clean_lines[1] if len(clean_lines) > 1 else ""),
                (2, clean_lines[2] if len(clean_lines) > 2 else ""),
                (3, clean_lines[3] if len(clean_lines) > 3 else ""),
                (7, ""),
                (3, "  [OK] BR101: WebView hardened + handler.cancel() + AAR clean"),
                (3, "  [OK] BR102: @JavascriptInterface guarded by origin allowlist"),
                (3, "  [OK] BR201: Intent component/selector cleared + resolveActivity"),
                (3, "  [OK] BR202: autoVerify=true + MAIN/LAUNCHER + exported=false"),
                (3, "  [OK] BR301: consent guard + canonicalPath + class allowlist"),
                (3, "  [OK] BR302: least-privilege perms + usesCleartextTraffic=false"),
                (7, ""),
                (3, "[exit_code=0]"),
            ],
            title="aar2uts bridge-audit  [2/3 hardened fixture]",
        )
        f3 = _render_terminal_frame(
            [
                (6, "$ python -m aar2uts bridge-audit examples/leaky-uts-bridge --out out"),
                (7, ""),
                (5, "Create-only refusal (never overwrites existing --out):"),
                *[(4, line) for line in refusal_lines[:10]],
                (7, ""),
                (5, "[exit_code=2]"),
                (7, ""),
                (2, "Zero third-party deps | 100% offline | read-only | zero-script CSP"),
                (2, "Boundary: static check only; validate in HBuilderX + real Android"),
            ],
            title="aar2uts bridge-audit  [3/3 create-only exit 2]",
        )
        # Total ~15 seconds: 5.5s + 5.5s + 4.0s
        _write_animated_gif(
            assets_dir / "bridge-audit-demo.gif",
            [(f1, 550), (f2, 550), (f3, 400)],
            width=760,
            height=396,
        )

    return transcript


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run offline aar2uts bridge-audit synthetic demo.")
    parser.add_argument(
        "--write-assets",
        action="store_true",
        help="Write transcript, SVG diagram, and animated GIF under docs/assets/.",
    )
    args = parser.parse_args(argv)
    transcript = run_demo(write_assets=args.write_assets)
    print(transcript, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
