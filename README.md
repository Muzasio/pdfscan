# pdfscan

**Check PDFs for hidden attacks before you open them.**

![Status: work in progress](https://img.shields.io/badge/status-work%20in%20progress-orange)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey)
![Sandbox: bubblewrap](https://img.shields.io/badge/sandbox-bubblewrap-2f7d5b)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

![pdfscan window showing a PDF with a hidden Windows executable](docs/images/gui.png)

## What is pdfscan?

pdfscan looks inside a PDF **without opening it** and finds JavaScript, actions that start programs, hidden files and known exploit code.

| Verdict | Meaning | Exit code |
|---|---|---|
| `CLEAN` | Nothing risky found | 0 |
| `SUSPICIOUS` | Risky features. Open with care | 1 |
| `MALICIOUS` | Clear attack signs. Do not open | 2 |
| `ERROR` | Could not be scanned | 3 |

## Features

- **CLI** for many files and folders, **window** for one file (drag and drop)
- **Fast:** normal PDFs are cleared in milliseconds, many files run in parallel
- **Safe:** the PDF is read in a sandbox with no network and no access to your files
- **Never runs anything** from the PDF
- **Optional:** YARA rules, ClamAV, JSON output

## How it works

```mermaid
flowchart LR
    A["PDF"] --> B["Quick scan"]
    B -->|clean| V["Verdict"]
    B -->|risky or hidden| C["Deep scan<br/>in sandbox"]
    C --> V
```

## Quick start

**1. System packages**

| Distro | Command |
|---|---|
| Arch | `sudo pacman -S bubblewrap pyside6` |
| Debian / Ubuntu | `sudo apt install bubblewrap python3-venv python3-pyside6.qtwidgets` |
| Fedora | `sudo dnf install bubblewrap python3-pyside6` |

**2. Install**

```sh
git clone https://github.com/Muzasio/pdfscan.git
cd pdfscan
python3 -m venv --system-site-packages .venv
.venv/bin/pip install .
```

**3. Run**

```sh
.venv/bin/pdfscan file.pdf             # one or more files
.venv/bin/pdfscan -r ~/Downloads       # a folder and its subfolders
.venv/bin/pdfscan-gui                  # window: drop a PDF on it
```

**Remove**

```sh
rm -rf ~/.cache/pdfscan
cd .. && rm -rf pdfscan
```

## Options

| Option | What it does |
|---|---|
| `-r` | Scan folders and subfolders |
| `-v` | Show all details |
| `-q` | Show only files that are not clean |
| `--quick` | Fastest, less thorough |
| `--deep` | Most thorough |
| `--json` | JSON output |
| `--rules FILE` | Your own YARA rules (`pip install '.[yara]'`) |
| `--clamav` | Also check with ClamAV (clamd must be running) |

## Known limits

- New, unknown attacks can still pass as CLEAN.
- Password-protected PDFs cannot be checked inside.
- Some normal PDFs (forms) use JavaScript and show as SUSPICIOUS.

## Status

**Tested:** Arch Linux, Python 3.14.
**Not tested yet:** Debian, Ubuntu, Fedora.

## License

MIT
