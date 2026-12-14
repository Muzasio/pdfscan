"""End-to-end tests on harmless generated samples.

Run:  PYTHONPATH=src python3 -m unittest discover -s tests -v
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pdfscan.scanner import CLEAN, MALICIOUS, SUSPICIOUS, Options, bwrap_ok, scan_file  # noqa: E402
from pdfscan.triage import triage  # noqa: E402

EXPECT = {
    "01-clean.pdf": (CLEAN, "triage"),
    "02-clean-objstm.pdf": (CLEAN, "deep"),
    "03-js-openaction.pdf": (SUSPICIOUS, "deep"),
    "04-js-obfuscated.pdf": (MALICIOUS, "deep"),
    "05-launch.pdf": (MALICIOUS, "deep"),
    "06-embedded-exe.pdf": (MALICIOUS, "deep"),
    "07-js-in-objstm.pdf": (SUSPICIOUS, "deep"),
    "08-hex-name.pdf": (MALICIOUS, "deep"),
    "09-link.pdf": (CLEAN, "triage"),
    "10-polyglot.pdf": (SUSPICIOUS, "deep"),
    "11-not-pdf.pdf": (SUSPICIOUS, "deep"),
}


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        subprocess.run([sys.executable, str(ROOT / "tools" / "make-samples.py"), str(cls.dir)],
                       check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_verdicts(self):
        for name, (verdict, stage) in EXPECT.items():
            with self.subTest(name):
                r = scan_file(str(self.dir / name), Options())
                self.assertEqual(r.verdict, verdict, r.findings)
                self.assertEqual(r.stage, stage)

    def test_objstm_blinds_triage(self):
        t = triage(str(self.dir / "07-js-in-objstm.pdf"))
        self.assertFalse(t.can_fast_clean)
        self.assertIn("object streams (names compressed)", t.blind)

    def test_hex_name_decoded(self):
        t = triage(str(self.dir / "08-hex-name.pdf"))
        self.assertGreater(t.obfuscated, 0)
        self.assertIn("JavaScript", t.names)

    def test_quick_mode_never_spawns(self):
        r = scan_file(str(self.dir / "07-js-in-objstm.pdf"), Options(mode="quick"))
        self.assertEqual(r.stage, "triage")
        self.assertTrue(any("blind" in f["rule"] for f in r.findings))

    def test_no_sandbox_same_result(self):
        r = scan_file(str(self.dir / "05-launch.pdf"), Options(sandbox=False))
        self.assertEqual(r.verdict, MALICIOUS)
        self.assertFalse(r.sandboxed)

    @unittest.skipUnless(bwrap_ok(), "bwrap not installed")
    def test_sandbox_used(self):
        r = scan_file(str(self.dir / "02-clean-objstm.pdf"), Options())
        self.assertTrue(r.sandboxed)

    def test_missing_file(self):
        r = scan_file(str(self.dir / "nope.pdf"), Options())
        self.assertEqual(r.verdict, "ERROR")

    def test_cli_exit_code(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        p = subprocess.run([sys.executable, "-m", "pdfscan.cli", "--no-cache", str(self.dir / "01-clean.pdf")],
                           env=env, capture_output=True)
        self.assertEqual(p.returncode, 0)
        p = subprocess.run([sys.executable, "-m", "pdfscan.cli", "--no-cache", str(self.dir / "05-launch.pdf")],
                           env=env, capture_output=True)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
