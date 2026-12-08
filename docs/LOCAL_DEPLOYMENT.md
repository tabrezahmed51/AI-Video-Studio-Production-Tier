# Local Deployment (Windows)

This guide covers running **AI Video Studio (Production Tier)** locally on Windows, plus the
one-click Desktop shortcut.

## Prerequisites

- Windows 10/11 with PowerShell 5.1+ (PowerShell 7 recommended)
- Python **3.11** (3.10-3.12 supported by the project; 3.11 is what the setup script prefers)
- `ffmpeg` on `PATH` for video/audio muxing (optional for the UI and text/image APIs)
- NVIDIA GPU + CUDA is optional; `llama-cpp-python` is installed in CPU mode by default

## One-shot setup

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1
```

The script:

1. Restricts the app folder to the current user (Windows ACL, inheritance removed)
2. Creates `.venv` with Python 3.11 if it does not exist
3. Installs `requirements.txt` (using prebuilt CPU wheels for `llama-cpp-python`)
4. Warns if `ffmpeg` is missing
5. Generates `assets/app.ico` from the branding artwork
6. Creates the **AI Video Studio** Desktop shortcut

Use `-SkipShortcut` to skip the shortcut step.

## Start / stop

Double-click **AI Video Studio** on the Desktop, or run:

```powershell
.\Start AI Video Studio.bat
```

- Dashboard: <http://127.0.0.1:7860>
- A browser tab opens automatically once the server is accepting connections
- Closing the console window (or `Ctrl+C`) stops the server
- Launching again while it is running just reopens the dashboard

## Credentials

Open **[ AI-API ]** in the dashboard to initialize the encrypted vault:

- Credentials are stored in `.vault.enc` (AES-256-GCM + PBKDF2) and never committed
- `.keys.json`, `.vault.enc`, `.capital_ledger.json`, `media/` output and `models/` are git-ignored
- On Windows the `0600` file mode is ignored, so the folder ACL is what protects the vault. `scripts/setup.ps1` pins it to the current user; run it after copying the app folder from another drive or machine
- An existing vault cannot be replaced while locked: unlock it with the current master password first
- On a shared PC, use a strong master password. Anyone who can read `.vault.enc` can attack it offline

## Tests

The project ships a UI + security audit that also runs in CI:

```powershell
.\.venv\Scripts\python.exe verify_ui_safety.py
```

Expected final line: `=== ALL 6 AUDIT CHECKS PASSED: UI & SECURITY ARCHITECTURE 100% VERIFIED ===`

> The vault file-permission check (`0600`) is POSIX-only and is skipped on Windows, where
> POSIX modes are not enforced.

## Troubleshooting

| Symptom | Fix |
| :--- | :--- |
| `UnicodeEncodeError: 'charmap' codec ...` | Use `Start AI Video Studio.bat` (sets `PYTHONUTF8=1` / `PYTHONIOENCODING=utf-8`) |
| `no module named cryptography` / `PIL` | Re-run `scripts\setup.ps1` |
| Port 7860 already in use | Stop the other process, or launch the shortcut to reuse the running instance |
| `llama-cpp-python` install tries to compile | Ensure `--only-binary=:all:` and the `abetlen` CPU wheel index are used (setup script does this) |

## Repository conventions

- `main` is the deployable branch
- Every change lands through a short-lived branch and a Pull Request
- CI (`.github/workflows/ci.yml`) runs `verify_ui_safety.py` on every PR
