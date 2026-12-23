"""Deterministic, dependency-free PDF writer (P2/P3).

Only the Python standard library is used, so reports generate on a stock
Kali/Python install with no reportlab/PyTorch/etc. Output is deterministic
for identical input records: no wall-clock timestamps are embedded in the
PDF metadata.
"""
from __future__ import annotations

import textwrap
import zlib
from dataclasses import dataclass, field

# A4 portrait / landscape in points.
PORTRAIT = (595, 842)
LANDSCAPE = (842, 595)
MARGIN = 42


def _escape(text: str) -> str:
    return (text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")
            .encode("latin-1", "replace").decode("latin-1"))


@dataclass
class _Line:
    text: str
    size: int = 9
    bold: bool = False
    color: tuple[float, float, float] = (0.08, 0.10, 0.14)
    space_before: int = 0


@dataclass
class PdfDocument:
    title: str
    page_size: tuple[int, int] = PORTRAIT
    footer: str = "AMASA - Automated Mobile Application Security Analyzer"
    _pages: list[list[_Line]] = field(default_factory=lambda: [[]])
    _y_used: float = 0.0

    @property
    def _usable_height(self) -> float:
        return self.page_size[1] - 2 * MARGIN - 28  # header/footer room

    @property
    def _chars(self) -> int:
        return int((self.page_size[0] - 2 * MARGIN) / 4.6)

    def _add(self, line: _Line) -> None:
        height = line.size * 1.45 + line.space_before
        if self._y_used + height > self._usable_height and self._pages[-1]:
            self._pages.append([])
            self._y_used = 0.0
        self._pages[-1].append(line)
        self._y_used += height

    def heading(self, text: str, level: int = 1) -> None:
        size = {1: 17, 2: 12.5, 3: 10.5}.get(level, 10)
        self._add(_Line(text, size=size, bold=True, color=(0.0, 0.45, 0.38),
                        space_before=12 if level > 1 else 0))

    def paragraph(self, text: str, size: int = 9, bold: bool = False) -> None:
        for chunk in str(text).split("\n"):
            if not chunk:
                self._add(_Line("", size=size))
                continue
            width = max(40, int(self._chars * 9 / size))
            for wrapped in textwrap.wrap(chunk, width=width) or [""]:
                self._add(_Line(wrapped, size=size, bold=bold))

    def bullet(self, text: str, size: int = 9) -> None:
        wrapped = textwrap.wrap(str(text), width=max(40, self._chars - 3)) or [""]
        self._add(_Line(f"-  {wrapped[0]}", size=size))
        for extra in wrapped[1:]:
            self._add(_Line(f"   {extra}", size=size))

    def table(self, headers: list[str], rows: list[list[str]],
              col_widths: list[float] | None = None, size: int = 7.5) -> None:
        """Fixed-width text table; long cells wrap inside their column."""
        total = self.page_size[0] - 2 * MARGIN
        if col_widths is None:
            col_widths = [total / len(headers)] * len(headers)
        scale = total / sum(col_widths)
        col_widths = [w * scale for w in col_widths]
        char_w = size * 0.52

        def render(cells: list[str], bold: bool, color) -> None:
            wrapped_cells = []
            for cell, width in zip(cells, col_widths):
                max_chars = max(4, int(width / char_w) - 1)
                wrapped_cells.append(textwrap.wrap(str(cell), width=max_chars) or [""])
            for i in range(max(len(c) for c in wrapped_cells)):
                parts = []
                for cell_lines, width in zip(wrapped_cells, col_widths):
                    text = cell_lines[i] if i < len(cell_lines) else ""
                    parts.append(text.ljust(max(4, int(width / char_w))))
                self._add(_Line("".join(parts).rstrip(), size=size, bold=bold, color=color))

        render(headers, bold=True, color=(0.0, 0.45, 0.38))
        self._add(_Line("-" * int(total / char_w), size=size, color=(0.6, 0.65, 0.7)))
        for row in rows:
            render(row, bold=False, color=(0.08, 0.10, 0.14))

    def spacer(self, points: int = 8) -> None:
        self._add(_Line("", size=points))

    # -- serialisation ---------------------------------------------------
    def _page_stream(self, lines: list[_Line], page_no: int, total_pages: int) -> bytes:
        width, height = self.page_size
        ops = ["BT"]
        y = height - MARGIN
        # Header band
        ops.append("0.02 0.10 0.16 rg")
        ops.append(f"0 {height - 30} {width} 30 re f")
        ops.append("1 1 1 rg /F2 10 Tf")
        ops.append(f"{MARGIN} {height - 20} Td (AMASA  |  {_escape(self.title)}) Tj")
        ops.append("ET")
        y -= 18
        for line in lines:
            y -= line.space_before + line.size * 1.45
            if not line.text:
                continue
            font = "/F2" if line.bold else "/F1"
            r, g, b = line.color
            ops.append(f"BT {r:.2f} {g:.2f} {b:.2f} rg {font} {line.size} Tf "
                       f"{MARGIN} {y:.1f} Td ({_escape(line.text)}) Tj ET")
        ops.append(f"BT 0.45 0.50 0.55 rg /F1 7.5 Tf {MARGIN} {MARGIN - 18} Td "
                   f"({_escape(self.footer)}  -  Page {page_no} of {total_pages}) Tj ET")
        return "\n".join(ops).encode("latin-1", "replace")

    def to_bytes(self) -> bytes:
        objects: list[bytes] = []

        def add(obj: bytes) -> int:
            objects.append(obj)
            return len(objects)  # 1-based object number

        # Reserve: 1=Catalog 2=Pages 3=Font regular 4=Font bold
        objects.extend([b"", b"", b"", b""])
        page_ids: list[int] = []
        total = len(self._pages)
        for i, lines in enumerate(self._pages, start=1):
            stream = zlib.compress(self._page_stream(lines, i, total))
            content_id = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream)
                             + stream + b"\nendstream")
            page_id = add(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.page_size[0]} "
                f"{self.page_size[1]}] /Contents {content_id} 0 R "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> >>".encode())
            page_ids.append(page_id)
        kids = " ".join(f"{p} 0 R" for p in page_ids)
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode()
        objects[2] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"

        out = bytearray(b"%PDF-1.4\n")
        offsets = []
        for i, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
        xref_pos = len(out)
        out += f"xref\n0 {len(objects) + 1}\n".encode()
        out += b"0000000000 65535 f \n"
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode()
        out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n").encode()
        return bytes(out)

    def save(self, path) -> None:
        from pathlib import Path
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(self.to_bytes())
