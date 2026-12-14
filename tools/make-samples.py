#!/usr/bin/env python3
"""Make harmless test PDFs that trigger each pdfscan check.

Usage:  python3 -I tools/make-samples.py OUT_FOLDER
No real malware: JavaScript only calls app.alert, the "exe" is 64 fake bytes.
"""

import sys
from pathlib import Path

import pikepdf
from pikepdf import Array, Dictionary, Name, Pdf, Stream, String


def base() -> Pdf:
    pdf = Pdf.new()
    pdf.add_blank_page(page_size=(200, 200))
    return pdf


def js_action(pdf: Pdf, code: str) -> Dictionary:
    return pdf.make_indirect(Dictionary(Type=Name.Action, S=Name.JavaScript, JS=String(code)))


def embed(pdf: Pdf, name: str, data: bytes) -> None:
    ef = pdf.make_stream(data)
    ef.Type = Name.EmbeddedFile
    spec = pdf.make_indirect(Dictionary(Type=Name.Filespec, F=String(name), UF=String(name), EF=Dictionary(F=ef)))
    pdf.Root.Names = Dictionary(EmbeddedFiles=Dictionary(Names=Array([String(name), spec])))


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    plain = dict(object_stream_mode=pikepdf.ObjectStreamMode.disable, compress_streams=True)

    # 1 clean, no object streams -> should hit the fast path
    base().save(out / "01-clean.pdf", **plain)

    # 2 clean but saved with object streams (modern style) -> deep scan, still CLEAN
    base().save(out / "02-clean-objstm.pdf", object_stream_mode=pikepdf.ObjectStreamMode.generate)

    # 3 JavaScript that runs on open -> SUSPICIOUS
    p = base()
    p.Root.OpenAction = js_action(p, "app.alert('pdfscan test');")
    p.save(out / "03-js-openaction.pdf", **plain)

    # 4 obfuscated JS on open (eval+unescape) -> MALICIOUS
    p = base()
    p.Root.OpenAction = js_action(p, "var s=unescape('%61%6c%65%72%74'); eval('app.'+s+'(1)');")
    p.save(out / "04-js-obfuscated.pdf", **plain)

    # 5 Launch action -> MALICIOUS
    p = base()
    p.Root.OpenAction = p.make_indirect(Dictionary(Type=Name.Action, S=Name.Launch, F=String("cmd.exe"),
                                                   Win=Dictionary(F=String("cmd.exe"), P=String("/c echo test"))))
    p.save(out / "05-launch.pdf", **plain)

    # 6 embedded fake .exe -> MALICIOUS
    p = base()
    embed(p, "invoice.pdf.exe", b"MZ" + b"\x00" * 62)
    p.save(out / "06-embedded-exe.pdf", **plain)

    # 7 JS hidden inside object streams (byte scan is blind) -> deep scan must find it
    p = base()
    p.Root.OpenAction = js_action(p, "app.alert('hidden');")
    p.save(out / "07-js-in-objstm.pdf", object_stream_mode=pikepdf.ObjectStreamMode.generate)

    # 8 hex-obfuscated name /J#61vaScript -> SUSPICIOUS or worse
    src = out / "03-js-openaction.pdf"
    data = src.read_bytes().replace(b"/JavaScript", b"/J#61vaScript", 1)
    (out / "08-hex-name.pdf").write_bytes(data)

    # 9 link only -> CLEAN (links are info)
    p = base()
    annot = p.make_indirect(Dictionary(Type=Name.Annot, Subtype=Name.Link, Rect=Array([0, 0, 50, 50]),
                                       A=Dictionary(S=Name.URI, URI=String("https://example.com/"))))
    p.pages[0].Annots = Array([annot])
    p.save(out / "09-link.pdf", **plain)

    # 10 junk before header (polyglot trick) -> SUSPICIOUS
    (out / "10-polyglot.pdf").write_bytes(b"GIF89a" + b"\x00" * 100 + (out / "01-clean.pdf").read_bytes())

    # 11 not a PDF at all
    (out / "11-not-pdf.pdf").write_bytes(b"hello, I am text\n")

    print(f"wrote {len(list(out.glob('*.pdf')))} samples to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
