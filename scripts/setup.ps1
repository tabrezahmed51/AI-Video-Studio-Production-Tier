param(
    [switch]$SkipShortcut
)

$ErrorActionPreference = "Stop"
$AppDir = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
Set-Location $AppDir

Write-Host "=== AI Video Studio - Local Setup ==="
Write-Host "App directory: $AppDir"

$venvPy = Join-Path $AppDir ".venv\Scripts\python.exe"

if (-not (Test-Path $venvPy)) {
    Write-Host "[1/4] Creating Python 3.11 virtual environment..."
    $basePy = (& py -3.11 -c "import sys; print(sys.executable)" 2>$null)
    if (-not $basePy) {
        throw "Python 3.11 not found. Install it (or run 'uv python install 3.11') and retry."
    }
    & $basePy -m venv .venv
} else {
    Write-Host "[1/4] Reusing existing virtual environment."
}

Write-Host "[2/4] Installing Python dependencies..."
& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install -r requirements.txt --only-binary=:all: `
    --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu

Write-Host "[3/4] Checking ffmpeg..."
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

Write-Host "[4/4] Finalizing..."
if (-not $SkipShortcut) {
    & (Join-Path $PSScriptRoot "create-shortcut.ps1") -AppDir $AppDir
}

Write-Host ""
Write-Host "Setup complete. Start the studio with:"
Write-Host "  .\Start AI Video Studio.bat"
Write-Host "Dashboard: http://127.0.0.1:7860"
