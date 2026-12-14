"""Scan orchestration: triage -> (sandboxed) deep scan -> verdict. Used by CLI and GUI."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .triage import triage

HERE = Path(__file__).resolve().parent
DEEP = HERE / "deep.py"
DEFAULT_RULES = HERE / "rules" / "pdf.yar"
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CLEAN, SUSPICIOUS, MALICIOUS, ERROR = "CLEAN", "SUSPICIOUS", "MALICIOUS", "ERROR"
EXIT_CODE = {CLEAN: 0, SUSPICIOUS: 1, MALICIOUS: 2, ERROR: 3}


@dataclass
class Options:
    mode: str = "auto"          # auto | quick | deep
    sandbox: bool = True
    timeout: int = 60           # wall seconds per file (deep scan)
    mem_mb: int = 2048
    rules: str | None = None    # YARA file; None = bundled rules if yara-python exists
    clamav: bool = False
    cache: bool = True


@dataclass
class Result:
    path: str
    verdict: str = CLEAN
    findings: list = field(default_factory=list)
    sha256: str = ""
    size: int = 0
    stage: str = "triage"       # triage | deep | cache
    sandboxed: bool = False
    seconds: float = 0.0
    javascript: list = field(default_factory=list)
    uris: list = field(default_factory=list)
    embedded: list = field(default_factory=list)
    info: dict = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


# ---------------------------------------------------------------- verdict
def verdict_of(findings: list) -> str:
    """critical -> MALICIOUS; JS that runs on open AND is obfuscated -> MALICIOUS;
    any high/medium -> SUSPICIOUS; only info/low -> CLEAN."""
    sev = [f["severity"] for f in findings]
    rules = " ".join(f["rule"] for f in findings)
    if "critical" in sev:
        return MALICIOUS
    runs_on_open = "Runs on open: OpenAction /JavaScript" in rules
    obfuscated = any(k in rules for k in ("JavaScript: eval", "JavaScript: unescape", "Hex-obfuscated", "long hex"))
    if runs_on_open and obfuscated:
        return MALICIOUS
    if "high" in sev or "medium" in sev:
        return SUSPICIOUS
    return CLEAN


# ---------------------------------------------------------------- cache
def cache_path() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "pdfscan"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    return base / "cache.sqlite"


class Cache:
    def __init__(self) -> None:
        p = cache_path()
        new = not p.exists()
        self.db = sqlite3.connect(p, timeout=10, check_same_thread=False)
        if new:
            os.chmod(p, 0o600)
        self.db.execute("CREATE TABLE IF NOT EXISTS r (k TEXT PRIMARY KEY, v TEXT, t REAL)")

    def get(self, key: str) -> dict | None:
        row = self.db.execute("SELECT v FROM r WHERE k=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key: str, value: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO r VALUES (?,?,?)", (key, json.dumps(value), time.time()))
        self.db.commit()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- sandbox
def lib_paths() -> list[str]:
    """Folders the worker needs for pikepdf (+ yara) when they are outside /usr."""
    paths = []
    for mod in ("pikepdf", "yara"):
        try:
            m = __import__(mod)
        except ImportError:
            continue
        f = Path(getattr(m, "__file__", "") or "")
        if not f:
            continue
        site = f.parent.parent if f.name == "__init__.py" else f.parent
        s = str(site)
        if s not in paths:
            paths.append(s)
    return paths


def bwrap_ok() -> bool:
    return shutil.which("bwrap") is not None


def build_cmd(pdf: str, opts: Options, rules: str | None) -> tuple[list[str], bool]:
    libs = lib_paths()
    py = os.path.realpath(sys.executable)
    worker_args = ["--mem-mb", str(opts.mem_mb), "--cpu-s", str(opts.timeout)]
    if not (opts.sandbox and bwrap_ok()):
        cmd = [py, "-I", str(DEEP), *worker_args]
        for lp in libs:
            cmd += ["--libpath", lp]
        if rules:
            cmd += ["--rules", rules]
        return cmd + ["--", pdf], False

    cmd = [
        "bwrap",
        "--unshare-all",            # no network, own pid/ipc/uts namespaces
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--ro-bind", str(DEEP), "/app/deep.py",
        "--ro-bind", pdf, "/input.pdf",
    ]
    for lp in libs:
        if not lp.startswith("/usr/"):
            cmd += ["--ro-bind", lp, lp]
    if py != "/usr/bin" and not py.startswith("/usr/"):
        pdir = str(Path(py).parent.parent)
        cmd += ["--ro-bind", pdir, pdir]
    inner = [py, "-I", "/app/deep.py", *worker_args]
    for lp in libs:
        inner += ["--libpath", lp]
    if rules:
        cmd += ["--ro-bind", rules, "/app/rules.yar"]
        inner += ["--rules", "/app/rules.yar"]
    return cmd + inner + ["--", "/input.pdf"], True


def run_deep(pdf: str, opts: Options) -> tuple[dict, bool]:
    rules = opts.rules
    if rules is None and DEFAULT_RULES.exists():
        rules = str(DEFAULT_RULES)
    cmd, sandboxed = build_cmd(pdf, opts, rules)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=opts.timeout + 5, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout after {opts.timeout}s (hostile or huge file)"}, sandboxed
    out = p.stdout.decode("utf-8", "replace").strip()
    try:
        data = json.loads(out) if out else None
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict):
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        msg = err[-1] if err else f"worker exit code {p.returncode}"
        if p.returncode < 0:
            msg = f"worker killed by signal {-p.returncode} (limit hit / crash)"
        return {"ok": False, "error": msg[:300]}, sandboxed
    return data, sandboxed


# ---------------------------------------------------------------- clamav
def clamav_scan(data: bytes) -> str | None:
    """Return the virus name if clamd finds something, else None. Needs clamd running."""
    exe = shutil.which("clamdscan")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "--no-summary", "-"], input=data, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None
    if p.returncode == 1:
        line = p.stdout.decode("utf-8", "replace").strip()
        return line.split(":", 1)[-1].replace("FOUND", "").strip() or "found"
    return None


# ---------------------------------------------------------------- main entry
def scan_file(path: str, opts: Options | None = None, cache: Cache | None = None) -> Result:
    opts = opts or Options()
    t0 = time.monotonic()
    res = Result(path=path)
    try:
        st = os.stat(path)
        if not os.path.isfile(path):
            raise OSError("not a regular file")
        res.size = st.st_size
        res.sha256 = sha256_file(path)
    except OSError as exc:
        res.verdict, res.error = ERROR, str(exc)
        return res

    key = f"{res.sha256}:{__version__}:{opts.mode}:{opts.clamav}"
    if cache and opts.cache:
        hit = cache.get(key)
        if hit:
            hit.update(path=path, stage="cache", seconds=round(time.monotonic() - t0, 4))
            return Result(**hit)

    tri = triage(path)
    res.findings = list(tri.findings)

    need_deep = opts.mode == "deep" or (opts.mode == "auto" and not tri.can_fast_clean)
    if tri.blind and opts.mode == "quick":
        res.findings.append({"severity": "info", "rule": "Quick mode is blind here", "detail": ", ".join(tri.blind)})

    if need_deep:
        res.stage = "deep"
        data, res.sandboxed = run_deep(os.path.abspath(path), opts)
        if data.get("ok"):
            # deep results replace triage guesses (deep sees the real structure)
            keep = [f for f in res.findings if "header" in f["rule"] or "EOF" in f["rule"] or "obfuscated" in f["rule"]]
            res.findings = keep + data.get("findings", [])
            res.javascript = data.get("javascript", [])
            res.uris = data.get("uris", [])
            res.embedded = data.get("embedded", [])
            res.info = data.get("info", {})
        else:
            res.error = data.get("error", "deep scan failed")
            res.findings.append({"severity": "medium", "rule": "Deep scan failed", "detail": res.error})

    if opts.clamav:
        with open(path, "rb") as fh:
            name = clamav_scan(fh.read())
        if name:
            res.findings.insert(0, {"severity": "critical", "rule": f"ClamAV: {name}", "detail": ""})

    res.findings.sort(key=lambda f: -SEV_ORDER.get(f["severity"], 0))
    res.verdict = verdict_of(res.findings)
    res.seconds = round(time.monotonic() - t0, 4)
    if cache and opts.cache and not res.error:
        cache.put(key, res.to_dict())
    return res
