"""pdfscan GUI: drop one PDF on the window, see the verdict and why."""

from __future__ import annotations

import html
import sys

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QHBoxLayout, QLabel, QPushButton,
    QTextBrowser, QVBoxLayout, QWidget,
)

from . import __version__
from .scanner import CLEAN, ERROR, MALICIOUS, SUSPICIOUS, Cache, Options, scan_file

VERDICT_STYLE = {
    CLEAN: ("#1e7d32", "CLEAN — nothing risky found"),
    SUSPICIOUS: ("#c77700", "SUSPICIOUS — has risky features, open with care"),
    MALICIOUS: ("#b71c1c", "MALICIOUS — do NOT open"),
    ERROR: ("#6a1b9a", "ERROR — could not scan"),
}
SEV_COLOR = {"critical": "#d32f2f", "high": "#e53935", "medium": "#f57c00", "low": "#0288d1", "info": "#888"}


class Worker(QObject):
    done = Signal(object)

    def __init__(self, path: str, opts: Options) -> None:
        super().__init__()
        self.path, self.opts = path, opts

    def run(self) -> None:
        try:
            cache = Cache() if self.opts.cache else None
            self.done.emit(scan_file(self.path, self.opts, cache))
        except Exception as exc:  # noqa: BLE001
            from .scanner import Result
            self.done.emit(Result(path=self.path, verdict=ERROR, error=str(exc)))


class Window(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"pdfscan {__version__}")
        self.setAcceptDrops(True)
        self.resize(640, 520)
        self.thread: QThread | None = None

        self.drop = QLabel("Drop a PDF here\n\nor click Open…")
        self.drop.setAlignment(Qt.AlignCenter)
        self.drop.setMinimumHeight(140)
        self._idle_style()

        self.verdict = QLabel("")
        self.verdict.setAlignment(Qt.AlignCenter)
        self.verdict.setWordWrap(True)

        self.details = QTextBrowser()
        self.details.setOpenLinks(False)  # never open links found in the PDF

        self.deep = QCheckBox("Always deep scan")
        open_btn = QPushButton("Open…")
        open_btn.clicked.connect(self.pick)

        row = QHBoxLayout()
        row.addWidget(self.deep)
        row.addStretch()
        row.addWidget(open_btn)

        lay = QVBoxLayout(self)
        lay.addWidget(self.drop)
        lay.addWidget(self.verdict)
        lay.addWidget(self.details, 1)
        lay.addLayout(row)

    def _idle_style(self, active: bool = False) -> None:
        border = "#42a5f5" if active else "#888"
        self.drop.setStyleSheet(
            f"QLabel {{ border: 3px dashed {border}; border-radius: 12px; font-size: 18px; padding: 16px; }}"
        )

    # drag and drop
    def dragEnterEvent(self, e: QDragEnterEvent) -> None:
        urls = e.mimeData().urls()
        if len(urls) >= 1 and urls[0].isLocalFile():
            e.acceptProposedAction()
            self._idle_style(True)

    def dragLeaveEvent(self, e) -> None:
        self._idle_style()

    def dropEvent(self, e: QDropEvent) -> None:
        self._idle_style()
        urls = [u for u in e.mimeData().urls() if u.isLocalFile()]
        if urls:
            self.start(urls[0].toLocalFile())
            if len(urls) > 1:
                self.details.append("<i>Only the first file was scanned. Use the CLI for many files.</i>")

    def pick(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a PDF", "", "PDF files (*.pdf);;All files (*)")
        if path:
            self.start(path)

    # scanning
    def start(self, path: str) -> None:
        if self.thread is not None:
            return
        self.drop.setText(f"Scanning…\n{path.rsplit('/', 1)[-1]}")
        self.verdict.setText("")
        self.details.clear()
        opts = Options(mode="deep" if self.deep.isChecked() else "auto")
        self.thread = QThread()
        self.worker = Worker(path, opts)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.done.connect(self.show_result)   # Window is a QObject -> queued to GUI thread
        self.worker.done.connect(self.thread.quit)
        self.thread.finished.connect(self._cleanup)
        self.thread.start()

    def _cleanup(self) -> None:
        # let Qt delete them; dropping Python refs while Qt still uses them can crash
        self.worker.deleteLater()
        self.thread.deleteLater()
        self._old = (self.thread, self.worker)
        self.thread = None

    def closeEvent(self, e) -> None:
        if self.thread is not None:
            self.thread.quit()
            self.thread.wait(3000)
        super().closeEvent(e)

    def show_result(self, r) -> None:
        color, text = VERDICT_STYLE[r.verdict]
        self.drop.setText("Drop another PDF here\n\nor click Open…")
        self.verdict.setText(text)
        self.verdict.setStyleSheet(
            f"QLabel {{ background: {color}; color: white; font-size: 20px; font-weight: bold;"
            " border-radius: 8px; padding: 12px; }"
        )
        e = html.escape
        parts = [f"<b>{e(r.path.rsplit('/', 1)[-1])}</b><br>",
                 f"<small>{r.size:,} bytes · {r.stage}{' · sandboxed' if r.sandboxed else ''} · {r.seconds:.2f}s"
                 f"<br>sha256 {e(r.sha256)}</small>"]
        if r.error:
            parts.append(f"<p style='color:#6a1b9a'>Error: {e(r.error)}</p>")
        if r.findings:
            parts.append("<h3>Findings</h3><ul>")
            for f in r.findings:
                c = SEV_COLOR.get(f["severity"], "#000")
                det = f" — <small>{e(f['detail'])}</small>" if f["detail"] else ""
                parts.append(f"<li><b style='color:{c}'>{e(f['severity'].upper())}</b> {e(f['rule'])}{det}</li>")
            parts.append("</ul>")
        if r.embedded:
            parts.append("<h3>Embedded files</h3><ul>")
            for x in r.embedded:
                parts.append(f"<li>{e(str(x['name']))} — {e(x['type'])}, {x['size']} bytes</li>")
            parts.append("</ul>")
        if r.uris:
            parts.append("<h3>Links (not clickable)</h3><ul>")
            parts += [f"<li><code>{e(u)}</code></li>" for u in r.uris[:30]]
            parts.append("</ul>")
        if r.javascript:
            parts.append("<h3>JavaScript (first part)</h3>")
            parts += [f"<pre>{e(js[:800])}</pre>" for js in r.javascript[:3]]
        self.details.setHtml("".join(parts))


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("pdfscan")
    app.setDesktopFileName("pdfscan")
    w = Window()
    w.show()
    if len(sys.argv) > 1:
        w.start(sys.argv[1])
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
