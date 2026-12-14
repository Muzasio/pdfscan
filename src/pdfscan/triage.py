"""Fast triage: regex over the raw bytes. No PDF parser, so it is safe to run
in the main process. Idea from Didier Stevens' pdfid.

Decides whether a file can be called CLEAN right away (fast path), or must go
to the deep scan.
"""

from __future__ import annotations

import mmap
import os
import re
from dataclasses import dataclass, field

# Name tokens like /JavaScript, also hex-escaped ones like /J#61vaScript.
NAME_RE = re.compile(rb"/([A-Za-z0-9#_.+\-]{2,40})")
HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")

# name -> (severity if seen, short reason)
RISKY = {
    b"JS": ("high", "JavaScript"),
    b"JavaScript": ("high", "JavaScript"),
    b"OpenAction": ("low", "action on open"),
    b"AA": ("low", "auto-action"),
    b"Launch": ("critical", "launches a program"),
    b"EmbeddedFile": ("high", "embedded file"),
    b"EmbeddedFiles": ("high", "embedded file"),
    b"RichMedia": ("high", "RichMedia/Flash"),
    b"XFA": ("medium", "XFA form"),
    b"SubmitForm": ("medium", "form submit"),
    b"ImportData": ("medium", "imports data"),
    b"GoToR": ("medium", "opens another file"),
    b"GoToE": ("medium", "opens embedded file"),
    b"JBIG2Decode": ("low", "JBIG2 image"),
}
# These hide object dictionaries inside compressed streams -> byte scan is blind.
BLINDING = {b"ObjStm": "object streams (names compressed)", b"Encrypt": "encrypted"}

MAX_TRIAGE = 1024 * 1024 * 1024  # 1 GiB: bigger files are reported, not scanned


@dataclass
class Triage:
    size: int = 0
    header_offset: int = -1
    eof_count: int = 0
    trailing_bytes: int = 0
    names: dict = field(default_factory=dict)   # risky name -> count
    blind: list = field(default_factory=list)    # reasons the byte scan cannot see all
    obfuscated: int = 0                          # names written with #xx escapes
    findings: list = field(default_factory=list)

    @property
    def can_fast_clean(self) -> bool:
        return (
            self.header_offset == 0
            and not self.blind
            and not self.obfuscated
            and not any(f["severity"] in ("medium", "high", "critical") for f in self.findings)
        )


def decode_name(raw: bytes) -> bytes:
    return HEX_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)


def triage(path: str) -> Triage:
    t = Triage()
    t.size = os.path.getsize(path)
    if t.size == 0:
        t.findings.append({"severity": "medium", "rule": "Empty file", "detail": ""})
        return t
    if t.size > MAX_TRIAGE:
        t.blind.append("file too big for triage")
        return t

    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        t.header_offset = mm.find(b"%PDF-", 0, 1024)
        if t.header_offset < 0:
            t.findings.append({"severity": "medium", "rule": "No %PDF header in first 1 KB", "detail": "not a PDF or disguised"})
        elif t.header_offset > 0:
            t.findings.append({"severity": "medium", "rule": "Data before %PDF header (polyglot trick)", "detail": f"{t.header_offset} bytes"})

        last_eof = mm.rfind(b"%%EOF")
        t.eof_count = mm[:].count(b"%%EOF") if t.size < 64 * 1024 * 1024 else -1
        if last_eof >= 0:
            tail = mm[last_eof + 5:].strip(b"\r\n\t \x00")
            t.trailing_bytes = len(tail)
            if t.trailing_bytes > 1024:
                t.findings.append({"severity": "medium", "rule": "Data after last %%EOF", "detail": f"{t.trailing_bytes} bytes appended"})

        for m in NAME_RE.finditer(mm):
            raw = m.group(1)
            name = raw
            if b"#" in raw:
                name = decode_name(raw)
                if name != raw and (name in RISKY or name in BLINDING):
                    t.obfuscated += 1
            if name in RISKY:
                t.names[name.decode()] = t.names.get(name.decode(), 0) + 1
            elif name in BLINDING:
                reason = BLINDING[name]
                if reason not in t.blind:
                    t.blind.append(reason)

    for name, n in t.names.items():
        sev, why = RISKY[name.encode()]
        t.findings.append({"severity": sev, "rule": f"/{name} x{n}", "detail": why})
    if t.obfuscated:
        t.findings.append({"severity": "high", "rule": "Hex-obfuscated names (/J#61vaScript style)", "detail": f"{t.obfuscated} names"})
    return t
