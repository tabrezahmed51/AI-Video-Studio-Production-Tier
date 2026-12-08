param(
    [switch]$SkipShortcut
)

$ErrorActionPreference = "Stop"
$AppDir = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
Set-Location $AppDir

Write-Host "=== AI Video Studio - Local Setup ==="
Write-Host "App directory: $AppDir"

$venvPy = Join-Path $AppDir ".venv\Scripts\python.exe"

Write-Host "[1/5] Hardening folder permissions (current user only)..."
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $AppDir /inheritance:r /grant:r "${me}:(OI)(CI)F" /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null

if (-not (Test-Path $venvPy)) {
    Write-Host "[2/5] Creating Python 3.11 virtual environment..."
    $basePy = (& py -3.11 -c "import sys; print(sys.executable)" 2>$null)
    if (-not $basePy) {
        throw "Python 3.11 not found. Install it (or run 'uv python install 3.11') and retry."
    }
    & $basePy -m venv .venv
} else {
    Write-Host "[2/5] Reusing existing virtual environment."
}

Write-Host "[3/5] Installing Python dependencies..."
& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install -r requirements.txt --only-binary=:all: `
    --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu

Write-Host "[4/5] Checking ffmpeg and application icon..."
if (Get-Command ffmpeg -ErrorAction SilentlyContinue) {
    Write-Host "      ffmpeg found: $((Get-Command ffmpeg).Source)"
} else {
    Write-Warning "ffmpeg not found on PATH. Video/audio muxing features need it: https://www.gyan.dev/ffmpeg/builds/"
}

if (-not (Test-Path (Join-Path $AppDir "assets\app.ico"))) {
    Write-Host "      Generating application icon..."
    $brand = Join-Path $AppDir "assets\branding\file_000000006b28820a90a975703de5de13.png"
    if (Test-Path $brand) {
        & $venvPy -c "from PIL import Image; im=Image.open(r'$brand').convert('RGBA'); s=min(im.size); im=im.crop(((im.width-s)//2,(im.height-s)//2,(im.width+s)//2,(im.height+s)//2)); im.save(r'$(Join-Path $AppDir "assets\app.ico")', sizes=[(16,16),(32,32),(48,48),(64,64),(128,128),(256,256)])"
    }
}

Write-Host "[5/5] Finalizing..."
if (-not $SkipShortcut) {
    & (Join-Path $PSScriptRoot "create-shortcut.ps1") -AppDir $AppDir
}

Write-Host ""
Write-Host "Setup complete. Start the studio with:"
Write-Host "  .\Start AI Video Studio.bat"
Write-Host "Dashboard: http://127.0.0.1:7860"
