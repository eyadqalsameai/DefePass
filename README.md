# DefePass

**Cross-Platform Defensive Password Policy Enforcement & Auditing Framework**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0078D6?logo=windows&logoColor=white)](#installation--setup)
[![License: MIT](https://img.shields.io/badge/License-MIT-27AE60.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-76%20passing-10B981)](#running-tests)

> [!WARNING]
> **Authorized Defensive Use Only**
> DefePass is strictly engineered for authorized defensive security auditing, compliance verification, and password policy awareness on systems you own or have explicit written authorization to audit. Plaintext passwords, candidate strings, and hash pre-images are **never** logged, printed, or persisted to disk.

---

## Overview & Key Features

**DefePass** enables system administrators and security teams to detect weak, compromised, or empty local account passwords across **Windows** and **Linux** endpoints while enforcing strict zero-leakage and memory-hygiene guarantees.

- **Pure In-Memory Windows SAM/NTLM Auditing ([`windows_auditor.py`](windows_auditor.py))**:
  - Elevates `SeBackupPrivilege` via Win32 APIs (`advapi32.dll` / `kernel32.dll`) and opens protected `HKLM\SYSTEM` and `HKLM\SAM` keys directly in RAM using `REG_OPTION_BACKUP_RESTORE` (`0x00000004`).
  - **Zero disk artifacts**: Never calls `reg save` and never creates `.hive` files on disk during live audits.
  - Decrypts the 16-byte `BootKey`, `HashedBootKey`, and user `V` structures in memory using `PyCryptodome` (both Windows 10/11 Revision 2 `AES-128-CBC` and legacy Revision 1 `ARC4`/`MD5` + per-RID `DES-ECB`).
  - Flags unset/empty passwords (`31d6cfe0d16ae931b73c59d7e0c089c0`) immediately as `Weak / Empty Password`, evaluates non-empty accounts in a single-pass $O(1)$ hash map via `Crypto.Hash.MD4` (OpenSSL 3 safe), and wipes sensitive `bytearray` buffers with `secure_wipe_buffer()`.
- **Multi-Core Linux `/etc/shadow` Auditing ([`linux_auditor.py`](linux_auditor.py))**:
  - Verifies `root` privileges (`os.geteuid() == 0`) and filters disabled/locked accounts (`!`, `*`, empty).
  - Audits active accounts in parallel across CPU cores via `concurrent.futures.ProcessPoolExecutor` (`max_workers=min(len(entries), os.cpu_count() or 1)`), loading the system `libcrypt` library safely inside each worker with explicit 64-bit `ctypes` prototypes (`yescrypt`, `SHA-512`, `SHA-256`, `bcrypt`).
  - Compares digests in constant time using `hmac.compare_digest()` and exits immediately (`break`) on the first match per account. In online mode, fetches the remote wordlist **once** in the main process before distributing candidates to workers.
- **Pluggable Wordlist Source Engine ([`source_plugin.py`](source_plugin.py) & [`wordlist_engine.py`](wordlist_engine.py))**:
  - **Local Generator Streaming (`-w` / `-p`)**: Streams huge dictionaries line-by-line with minimal RAM usage.
  - **Online HTTPS Streaming (`-i -u`)**: Uses standard-library `urllib.request` with `certifi` CA verification, automatic GitHub `/blob/` $\rightarrow$ `raw.githubusercontent.com` URL normalization, transparent `.gz` decompression, `text/html` rejection guardrails, `15s` timeout, and optional `--limit <N>`.
- **Interactive Tkinter GUI Checker ([`gui_checker.py`](gui_checker.py))**:
  - Loads dictionaries into a normalized `set()` for instant $O(1)$ lookup against leaked/weak lists.
  - Provides a real-time **5-Rule Policy Strength Indicator** (`Length >= 12`, uppercase, lowercase, digit, special symbol) on `<KeyRelease>`, masked input (`show="*"`), and strict **zero-logging / no disk export**.
- **Safe Report Exporter ([`report_exporter.py`](report_exporter.py))**:
  - Performs pre-flight write permission checks (`validate_output_path()`) before audits run.
  - Exports sanitized findings containing **only** `Username | Algorithm | Status` in `txt`, `csv`, or `json` format (`-o`, `--format`).
- **Automatic `.venv` Bootstrapper ([`main.py`](main.py))**:
  - Automatically creates `.venv` (with `--without-pip` fallback if needed), runs a deep submodule import probe (`Crypto`, `impacket`, `certifi`), performs two-stage repair (`pip install` $\rightarrow$ `--force-reinstall --no-cache-dir`), and re-executes seamlessly inside `.venv`.

---

## Architecture

![DefePass Architecture Diagram](architecture_diagram.png)

---

## Installation & Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/<your-username>/DefePass.git
cd DefePass
```

### Step 2: Windows Setup & Execution

1. Open **PowerShell as Administrator** (_"Run as Administrator"_).
2. _(Lab Environments Only)_ Because `requirements.txt` includes `impacket`, Windows Defender may quarantine `impacket` files inside `.venv` on some systems. If needed in your authorized lab environment, add the DefePass folder to Windows Defender exclusions first:
   ```powershell
   Add-MpPreference -ExclusionPath (Get-Location).Path
   ```
3. Run DefePass directly—no manual virtual environment activation is required:
   ```powershell
   python main.py --audit
   ```
   On first run, `main.py` automatically creates `.venv`, installs dependencies from [`requirements.txt`](requirements.txt), probes all required submodules, and re-executes inside `.venv`.

### Step 3: Linux Setup & Execution (Ubuntu / Debian / Kali)

1. Install `python3-venv` and `python3-tk` (if not already present) so automatic virtual environment setup and the Tkinter GUI work cleanly:
   ```bash
   sudo apt update && sudo apt install -y python3-venv python3-tk
   ```
2. Run the automated audit with `sudo` (required to read `/etc/shadow`):
   ```bash
   sudo python3 main.py --audit
   ```

---

## CLI Reference & Practical Examples

### Command-Line Options

| Group                  | Flag(s)                            | Default            | Description                                                                                        |
| ---------------------- | ---------------------------------- | ------------------ | -------------------------------------------------------------------------------------------------- |
| **Audit Modes**        | `--audit`                          | _(required group)_ | Auto-detect OS via `platform.system()` and audit local Linux `/etc/shadow` or Windows SAM.         |
|                        | `--audit-linux`                    | —                  | Run defensive audit against a Linux `/etc/shadow` file.                                            |
|                        | `--audit-windows`                  | —                  | Run defensive audit against live Windows SAM (in-memory), offline hives, or NTLM dump.             |
|                        | `--gui`                            | —                  | Launch the interactive Tkinter password safety & policy strength checker GUI.                      |
| **Wordlist Sources**   | `-w`, `-p`, `--wordlist`, `--path` | `wordlist.txt`     | Path to a local password dictionary file.                                                          |
|                        | `-i`, `--online`                   | `False`            | Stream wordlist candidates from a remote HTTPS URL (`-u` required; cannot combine with `-w`/`-p`). |
|                        | `-u`, `--url`                      | —                  | Target `https://` URL for online streaming (supports raw text, `.gz`, and GitHub `/blob/` links).  |
|                        | `--limit`                          | Unlimited          | Positive integer limit capping the number of streamed wordlist candidates.                         |
| **Output & Reporting** | `-o`, `--output`                   | —                  | Filepath to save the sanitized audit report (blocked with `--gui`).                                |
|                        | `--format`                         | `txt`              | Export report format: `txt`, `csv`, or `json`.                                                     |
|                        | `-v`, `--verbose`                  | `False`            | Enable verbose status logging (never logs passwords or hashes).                                    |
|                        | `-h`, `--help`                     | —                  | Show structured CLI help and examples.                                                             |
| **OS-Specific**        | `--shadow`                         | `/etc/shadow`      | Custom path to a `/etc/shadow`-formatted file (with `--audit-linux`).                              |
|                        | `--sam`                            | —                  | Offline Windows `SAM` registry hive path (with `--audit-windows` + `--system`).                    |
|                        | `--system`                         | —                  | Offline Windows `SYSTEM` registry hive path (with `--audit-windows` + `--sam`).                    |
|                        | `--ntlm`                           | —                  | Exported NTLM hash dump (`user:rid:lm:nt:::` or `user:nt`) for offline auditing without Admin.     |

### Practical Examples

```powershell
# 1. Windows: Live pure in-memory SAM audit as Administrator
python main.py --audit

# 2. Windows: Live audit streaming an online HTTPS wordlist (GitHub blob URLs auto-normalize to raw)
python main.py --audit -i -u https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/10-million-password-list-top-1000.txt --limit 1000

# 3. Windows: Export sanitized audit findings to JSON
python main.py --audit-windows -o report.json --format json

# 4. Windows: Audit an offline NTLM hash dump without Administrator privileges
python main.py --audit-windows --ntlm hashes.txt -w wordlist.txt -o report.csv --format csv

# 5. Interactive GUI Password & Policy Checker (local or online wordlist)
python main.py --gui -p wordlist.txt
python main.py --gui -i -u https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10-million-password-list-top-1000.txt --limit 1000
```

```bash
# 6. Linux: Live /etc/shadow audit exporting findings to CSV
sudo python3 main.py --audit-linux -o linux_report.csv --format csv

# 7. Linux: Live audit using a compressed (.gz) HTTPS wordlist capped at 5,000 candidates
sudo python3 main.py --audit -i -u https://example.com/rockyou.txt.gz --limit 5000
```

### Sample Exported Report (`JSON`)

```json
[
  {
    "Username": "Administrator",
    "Algorithm": "NTLM",
    "Status": "Weak / Empty Password"
  },
  {
    "Username": "audit_weak",
    "Algorithm": "NTLM",
    "Status": "Weak / Matched"
  },
  {
    "Username": "audit_strong",
    "Algorithm": "NTLM",
    "Status": "Strong / Not Matched"
  }
]
```

---

## Running Tests

Run the full unit test suite (76 tests covering Windows pure in-memory SAM crypto & registry readers, Linux parallel `libcrypt` auditing, pluggable local/HTTPS sourcing, CLI validation & `.venv` auto-repair, GUI policy rules, and safe report export):

```powershell
# Using the project's virtual environment on Windows
.\.venv\Scripts\python.exe -m unittest discover tests -v
```

```bash
# Or directly with Python inside an initialized environment (Linux/Windows)
python -m unittest discover tests -v
```

---

## Project Structure

```text
DefePass/
├── .gitignore                              # Excludes .venv/, __pycache__/, *.hive, and exported reports
├── LICENSE                                 # MIT License
├── README.md                               # Project documentation
├── architecture_diagram.png                # System & dataflow diagram (raster)
├── main.py                                 # Unified CLI/GUI entry point, validation & .venv bootstrapper
├── source_plugin.py                        # Pluggable wordlist engine (local & HTTPS/.gz streaming)
├── wordlist_engine.py                      # Generator streaming, O(1) set loader & secure_wipe_buffer
├── linux_auditor.py                        # Multi-core Linux /etc/shadow auditor (ctypes libcrypt)
├── windows_auditor.py                      # Pure in-memory Windows SAM/BootKey auditor (advapi32 + PyCryptodome)
├── gui_checker.py                          # Interactive Tkinter password & 5-rule policy checker GUI
├── report_exporter.py                      # Pre-flight validated TXT/CSV/JSON report exporter
├── requirements.txt                        # pycryptodome, impacket, certifi
├── wordlist.txt                            # Sample dictionary for defensive testing
└── tests/                                  # Unit test suite (76 tests)
    ├── test_gui_checker.py                 # GUI evaluation, policy rules & hidden Tk UI tests
    ├── test_linux_auditor.py               # Privilege checks, shadow parsing & ProcessPoolExecutor tests
    ├── test_main_cli.py                    # CLI validation, routing & .venv auto-repair tests
    ├── test_report_exporter.py             # Path validation, formatters & zero-leakage tests
    ├── test_source_plugin.py               # Local/HTTPS streaming, certifi SSL, gzip & GitHub URL tests
    ├── test_windows_auditor.py             # BootKey, AES/RC4 F/V decryption, registry mocks & zero-disk tests
    └── test_wordlist_engine.py             # Generator streaming, set normalization & buffer wiping tests
```

Clickable file index:
[`main.py`](main.py) · [`source_plugin.py`](source_plugin.py) · [`wordlist_engine.py`](wordlist_engine.py) · [`linux_auditor.py`](linux_auditor.py) · [`windows_auditor.py`](windows_auditor.py) · [`gui_checker.py`](gui_checker.py) · [`report_exporter.py`](report_exporter.py) · [`requirements.txt`](requirements.txt) · [`wordlist.txt`](wordlist.txt) · [`LICENSE`](LICENSE) · [`.gitignore`](.gitignore) · [`tests/`](tests/)
