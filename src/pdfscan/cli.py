"""pdfscan command line: scan many PDFs (files and folders) in parallel."""

from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .scanner import CLEAN, ERROR, EXIT_CODE, MALICIOUS, SUSPICIOUS, Cache, Options, scan_file

COLOR = {CLEAN: "\033[32m", SUSPICIOUS: "\033[33m", MALICIOUS: "\033[31;1m", ERROR: "\033[35m"}
SEV_COLOR = {"critical": "\033[31;1m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def looks_like_pdf(p: Path) -> bool:
    if p.suffix.lower() == ".pdf":
        return True
    try:
        with open(p, "rb") as fh:
            return b"%PDF-" in fh.read(1024)
    except OSError:
        return False


def collect(paths: list[str], recursive: bool, sniff: bool) -> list[str]:
    """Files given directly are always scanned. Folders: *.pdf (or sniffed). Symlinks in folders are skipped."""
    out: list[str] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            out.append(str(p))
        elif p.is_dir():
            it = p.rglob("*") if recursive else p.iterdir()
            for f in it:
                if f.is_symlink() or not f.is_file():
                    continue
                if f.suffix.lower() == ".pdf" or (sniff and looks_like_pdf(f)):
                    out.append(str(f))
        else:
            print(f"pdfscan: not found: {raw}", file=sys.stderr)
    return sorted(set(out))


def print_result(r, verbose: bool, color: bool) -> None:
    c = (lambda k, d: d.get(k, "")) if color else (lambda k, d: "")
    tag = f"{c(r.verdict, COLOR)}{r.verdict:<10}{RESET if color else ''}"
    extra = f"  [{r.stage}{', sandbox' if r.sandboxed else ''}, {r.seconds:.2f}s]" if verbose else ""
    print(f"{tag} {r.path}{extra}")
    shown = r.findings if verbose else [f for f in r.findings if f["severity"] not in ("info", "low")]
    for f in shown:
        sev = f["severity"]
        det = f"  ({f['detail']})" if f["detail"] else ""
        print(f"    {c(sev, SEV_COLOR)}{sev:<8}{RESET if color else ''} {f['rule']}{det}")
    if r.error:
        print(f"    error: {r.error}")
    if verbose:
        for e in r.embedded:
            print(f"    embedded: {e['name']}  {e['type']}  {e['size']} bytes  sha256={e['sha256']}")
        for u in r.uris[:20]:
            print(f"    link: {u}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pdfscan",
        description="Fast static scan of PDFs for malicious content (JavaScript, launch actions, "
        "embedded files, exploits). Never opens or renders the PDF.",
        epilog="Exit code: 0 all clean, 1 suspicious found, 2 malicious found, 3 errors.",
    )
    ap.add_argument("paths", nargs="+", help="PDF files and/or folders")
    ap.add_argument("-r", "--recursive", action="store_true", help="scan folders recursively")
    ap.add_argument("--sniff", action="store_true", help="in folders, also scan files without .pdf extension that start like a PDF")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--quick", action="store_true", help="byte triage only (fastest, can miss hidden objects)")
    mode.add_argument("--deep", action="store_true", help="always do the deep scan (slower, most thorough)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4, help="parallel files (default: CPU cores)")
    ap.add_argument("-t", "--timeout", type=int, default=60, help="seconds per file for deep scan (default 60)")
    ap.add_argument("--no-sandbox", action="store_true", help="run the parser without bubblewrap (still with limits)")
    ap.add_argument("--no-cache", action="store_true", help="ignore and do not write the result cache")
    ap.add_argument("--clamav", action="store_true", help="also ask ClamAV (clamd must be running)")
    ap.add_argument("--rules", help="YARA rules file (needs yara-python)")
    ap.add_argument("--json", action="store_true", help="print JSON (one object per file, in a list)")
    ap.add_argument("-q", "--only-bad", action="store_true", help="print only suspicious/malicious/error files")
    ap.add_argument("-v", "--verbose", action="store_true", help="show all findings, links, embedded files, timing")
    ap.add_argument("--version", action="version", version=f"pdfscan {__version__}")
    a = ap.parse_args(argv)

    if a.rules and not os.path.isfile(a.rules):
        ap.error(f"rules file not found: {a.rules}")
    files = collect(a.paths, a.recursive, a.sniff)
    if not files:
        print("pdfscan: no PDF files found", file=sys.stderr)
        return EXIT_CODE[ERROR]

    opts = Options(
        mode="quick" if a.quick else "deep" if a.deep else "auto",
        sandbox=not a.no_sandbox,
        timeout=max(5, a.timeout),
        rules=os.path.abspath(a.rules) if a.rules else None,
        clamav=a.clamav,
        cache=not a.no_cache,
    )
    cache = Cache() if opts.cache else None
    color = sys.stdout.isatty() and not a.json and "NO_COLOR" not in os.environ

    results = []
    # Threads are enough: the heavy work happens in worker processes / C regex.
    with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        for r in pool.map(lambda f: scan_file(f, opts, cache), files):
            results.append(r)
            if not a.json and not (a.only_bad and r.verdict == CLEAN):
                print_result(r, a.verbose, color)

    if a.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        counts = {v: sum(r.verdict == v for r in results) for v in (CLEAN, SUSPICIOUS, MALICIOUS, ERROR)}
        total = sum(r.seconds for r in results)
        print(f"\n{len(results)} files: " + ", ".join(f"{n} {v.lower()}" for v, n in counts.items() if n) + f"  (cpu-time {total:.2f}s)")

    return max(EXIT_CODE[r.verdict] for r in results)


if __name__ == "__main__":
    sys.exit(main())
