"""Deep PDF analysis worker.

Runs as its own process (normally inside bubblewrap), started as:
    python3 -I deep.py [--libpath DIR]... [--rules FILE] PDF
Prints one JSON object on stdout. Self-contained on purpose: stdlib + pikepdf
(+ optional yara-python), because `-I` blocks imports from the package folder.
It never renders the PDF and never runs its JavaScript.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import resource
import sys

MAX_STREAM = 64 * 1024 * 1024      # never decode a stream bigger than this
MAX_JS_KEEP = 2000                 # chars of JS kept in the report
MAX_OBJECTS = 500_000              # stop walking after this many objects

# Exploit-ish JavaScript patterns (seen in old Reader exploits and droppers).
JS_PATTERNS = {
    "eval": (r"\beval\s*\(", "high"),
    "unescape": (r"\bunescape\s*\(", "high"),
    "fromCharCode": (r"String\.fromCharCode", "medium"),
    "heap spray (%u escapes)": (r"(%u[0-9a-fA-F]{4}){8,}", "critical"),
    "util.printf (CVE-2008-2992)": (r"util\.printf", "critical"),
    "Collab.getIcon (CVE-2009-0927)": (r"Collab\.getIcon", "critical"),
    "Collab.collectEmailInfo (CVE-2007-5659)": (r"collectEmailInfo", "critical"),
    "media.newPlayer (CVE-2009-4324)": (r"media\.newPlayer", "critical"),
    "getAnnots (CVE-2009-1492)": (r"getAnnots", "high"),
    "spell.customDictionaryOpen": (r"customDictionaryOpen", "critical"),
    "exportDataObject (drops embedded file)": (r"exportDataObject", "critical"),
    "launchURL / submitForm": (r"launchURL|submitForm|mailDoc", "medium"),
    "long hex/escaped blob": (r"(\\x[0-9a-fA-F]{2}){40,}", "high"),
}

# Magic bytes for files hidden inside the PDF.
MAGIC = [
    (b"MZ", "Windows executable", "critical"),
    (b"\x7fELF", "Linux executable", "critical"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java class", "critical"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable", "critical"),
    (b"#!", "script (shebang)", "critical"),
    (b"\xd0\xcf\x11\xe0", "Office OLE document (macros possible)", "high"),
    (b"PK\x03\x04", "ZIP / Office XML / JAR / APK", "high"),
    (b"Rar!", "RAR archive", "high"),
    (b"7z\xbc\xaf", "7-Zip archive", "high"),
    (b"%PDF", "PDF inside PDF", "medium"),
]
DANGER_EXT = re.compile(
    r"\.(exe|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi|dll|jar|sh|elf|docm|xlsm|pptm|iso|img)$",
    re.I,
)


def set_limits(mem_mb: int, cpu_s: int) -> None:
    """Hard limits for this process: memory, CPU time, no file writes."""
    for res, val in (
        (resource.RLIMIT_AS, mem_mb * 1024 * 1024),
        (resource.RLIMIT_CPU, cpu_s),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_CORE, 0),
    ):
        try:
            resource.setrlimit(res, (val, val))
        except (ValueError, OSError):
            pass


class Report:
    def __init__(self) -> None:
        self.findings: list[dict] = []
        self.js: list[str] = []
        self.uris: list[str] = []
        self.embedded: list[dict] = []
        self.info: dict = {}
        self.ef_streams: dict = {}   # objgen -> EmbeddedFile stream
        self.ef_named: set = set()   # objgens already checked through a Filespec

    def add(self, severity: str, rule: str, detail: str = "") -> None:
        item = {"severity": severity, "rule": rule, "detail": detail[:300]}
        if item not in self.findings:
            self.findings.append(item)


def safe_bytes(obj) -> bytes | None:
    """Decoded stream bytes, or None if too big / broken."""
    try:
        length = int(obj.get("/Length", 0))
        if length > MAX_STREAM:
            return None
        data = obj.read_bytes()
        return data if len(data) <= MAX_STREAM else None
    except Exception:
        return None


def js_text(value) -> str:
    import pikepdf

    if isinstance(value, pikepdf.Stream):
        data = safe_bytes(value)
        return data.decode("latin-1", "replace") if data else ""
    if isinstance(value, pikepdf.String):
        return bytes(value).decode("latin-1", "replace")
    return ""


def check_js(code: str, rep: Report, where: str) -> None:
    if not code:
        return
    rep.js.append(code[:MAX_JS_KEEP])
    for name, (pat, sev) in JS_PATTERNS.items():
        if re.search(pat, code):
            rep.add(sev, f"JavaScript: {name}", where)


def check_embedded(name: str, data: bytes | None, rep: Report, rules) -> None:
    entry = {"name": name, "size": None, "type": "unknown", "sha256": None}
    if data is None:
        rep.add("high", "Embedded file (could not read / too big)", name)
        rep.embedded.append(entry)
        return
    entry["size"] = len(data)
    entry["sha256"] = hashlib.sha256(data).hexdigest()
    sev = "high"
    for magic, label, msev in MAGIC:
        if data.startswith(magic):
            entry["type"] = label
            sev = msev
            break
    if DANGER_EXT.search(name or ""):
        sev = "critical"
        entry["type"] += " (dangerous extension)"
    rep.add(sev, f"Embedded file: {entry['type']}", name)
    rep.embedded.append(entry)
    yara_scan(rules, data, rep, f"embedded {name}")


def yara_scan(rules, data: bytes, rep: Report, where: str) -> None:
    if rules is None or not data:
        return
    try:
        for m in rules.match(data=data, timeout=10):
            sev = str(m.meta.get("severity", "high")) if hasattr(m, "meta") else "high"
            rep.add(sev, f"YARA: {m.rule}", where)
    except Exception as exc:  # noqa: BLE001
        rep.add("info", "YARA error", str(exc))


def action_type(d) -> str:
    try:
        return str(d.get("/S", ""))
    except Exception:
        return ""


def analyze(path: str, rules) -> dict:
    import pikepdf

    rep = Report()
    try:
        pdf = pikepdf.open(path, password="", suppress_warnings=True)
    except pikepdf.PasswordError:
        rep.add("medium", "Encrypted with a password: cannot look inside", "")
        return finish(rep, encrypted=True)
    except Exception as exc:  # noqa: BLE001
        rep.add("medium", "PDF parser failed (broken or hostile file)", str(exc))
        return finish(rep, broken=True)

    with pdf:
        rep.info["pages"] = len(pdf.pages)
        rep.info["version"] = pdf.pdf_version
        if pdf.is_encrypted:
            rep.add("info", "Encrypted (opened with empty password)", "")

        try:
            problems = pdf.check_pdf_syntax() if hasattr(pdf, "check_pdf_syntax") else pdf.check()
        except Exception:
            problems = []
        if problems:
            rep.add("low", f"Structure problems: {len(problems)}", str(problems[0]))

        root = pdf.Root
        if "/OpenAction" in root:
            oa = root.OpenAction
            s = action_type(oa) if isinstance(oa, pikepdf.Dictionary) else ""
            if s in ("/JavaScript", "/Launch", "/URI", "/SubmitForm", "/ImportData", "/GoToR", "/GoToE"):
                rep.add("high", f"Runs on open: OpenAction {s}", "")
        if "/AA" in root:
            rep.add("medium", "Document auto-actions (/AA)", "")
        if "/AcroForm" in root and "/XFA" in root.AcroForm:
            rep.add("medium", "XFA form (often used by exploits)", "")
        names = root.get("/Names")
        if isinstance(names, pikepdf.Dictionary) and "/JavaScript" in names:
            rep.add("high", "Document-level JavaScript (/Names /JavaScript)", "")

        count = 0
        for obj in pdf.objects:
            count += 1
            if count > MAX_OBJECTS:
                rep.add("medium", "Too many objects, stopped early", str(MAX_OBJECTS))
                break
            if not isinstance(obj, pikepdf.Dictionary):  # Streams are Dictionaries too
                continue
            try:
                inspect_obj(obj, rep, rules)
            except Exception as exc:  # noqa: BLE001
                rep.add("info", "Object read error", str(exc))
        rep.info["objects"] = count
        for objgen, stream in rep.ef_streams.items():
            if objgen not in rep.ef_named:
                check_embedded(f"unnamed (obj {objgen[0]})", safe_bytes(stream), rep, rules)

    return finish(rep)


def inspect_obj(obj, rep: Report, rules) -> None:
    import pikepdf

    keys = set(obj.keys())
    s = action_type(obj)
    objid = f"obj {obj.objgen[0]}" if obj.is_indirect else "direct obj"

    if "/JS" in keys:
        rep.add("high", "JavaScript present", objid)
        check_js(js_text(obj.JS), rep, objid)
        if isinstance(obj.JS, pikepdf.Stream):
            data = safe_bytes(obj.JS)
            if data:
                yara_scan(rules, data, rep, objid)
    if s == "/Launch" or "/Launch" in keys:
        targets = []
        for k in ("/F", "/Win", "/Unix", "/Mac"):
            if k not in keys:
                continue
            v = obj[k]
            if isinstance(v, pikepdf.Dictionary):
                targets.append(" ".join(str(v[x]) for x in ("/F", "/P") if x in v))
            else:
                targets.append(str(v))
        target = " | ".join(dict.fromkeys(t for t in targets if t))[:200]
        rep.add("critical", "Launch action (starts a program)", f"{objid} {target}")
    if s in ("/SubmitForm", "/ImportData"):
        rep.add("medium", f"Form action {s}", objid)
    if s in ("/GoToR", "/GoToE"):
        rep.add("medium", f"Opens another file {s}", objid)
    if "/URI" in keys:
        uri = str(obj.URI)[:500] if not isinstance(obj.URI, pikepdf.Dictionary) else ""
        if uri and uri not in rep.uris:
            rep.uris.append(uri)
            low = uri.lower()
            if low.startswith(("file:", "smb:", "\\\\", "javascript:", "data:")):
                rep.add("high", "Dangerous link type", uri)
    if "/AA" in keys and "/Type" in keys and str(obj.Type) == "/Page":
        rep.add("medium", "Page auto-action (/AA on page open/close)", objid)
    if "/RichMedia" in keys or str(obj.get("/Subtype", "")) == "/RichMedia":
        rep.add("high", "RichMedia (Flash/embedded media)", objid)
    if "/JBIG2Decode" in str(obj.get("/Filter", "")):
        rep.add("low", "JBIG2 image (past CVEs)", objid)
    if str(obj.get("/Type", "")) == "/EmbeddedFile" and isinstance(obj, pikepdf.Stream) and obj.is_indirect:
        rep.ef_streams[obj.objgen] = obj  # checked after the walk if no Filespec names it
    if "/EF" in keys and isinstance(obj.EF, pikepdf.Dictionary):
        name = str(obj.get("/UF", obj.get("/F", "")))
        for key in ("/F", "/UF"):
            stream = obj.EF.get(key)
            if isinstance(stream, pikepdf.Stream):
                if stream.is_indirect:
                    if stream.objgen in rep.ef_named:
                        continue
                    rep.ef_named.add(stream.objgen)
                check_embedded(name, safe_bytes(stream), rep, rules)
                break


SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def finish(rep: Report, **flags) -> dict:
    return {
        "ok": True,
        "findings": sorted(rep.findings, key=lambda f: -SEV_ORDER.get(f["severity"], 0)),
        "javascript": rep.js[:20],
        "uris": rep.uris[:200],
        "embedded": rep.embedded[:100],
        "info": rep.info,
        **flags,
    }


def load_rules(path: str | None):
    if not path:
        return None
    try:
        import yara  # optional
    except ImportError:
        return None
    try:
        return yara.compile(filepath=path)
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pdf")
    ap.add_argument("--libpath", action="append", default=[])
    ap.add_argument("--rules")
    ap.add_argument("--mem-mb", type=int, default=2048)
    ap.add_argument("--cpu-s", type=int, default=60)
    a = ap.parse_args()

    for p in a.libpath:
        sys.path.append(p)
    set_limits(a.mem_mb, a.cpu_s)
    try:
        rules = load_rules(a.rules)
        out = analyze(a.pdf, rules)
        if a.rules and rules is not None:
            with open(a.pdf, "rb") as fh:
                data = fh.read(MAX_STREAM)
            r2 = Report()
            yara_scan(rules, data, r2, "raw file")
            out["findings"] = r2.findings + out["findings"]
    except MemoryError:
        out = {"ok": False, "error": "memory limit hit (possible decompression bomb)"}
    except Exception as exc:  # noqa: BLE001
        out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
