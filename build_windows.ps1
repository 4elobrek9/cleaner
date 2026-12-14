$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3 is required to build the Windows release."
}

$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    python -m venv .\.venv
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

& $python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "Python 3.10 or later is required in .venv."
}

Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
& $python -m pip install -r .\requirements.txt -r .\requirements-build.txt
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

foreach ($artifact in @(
    ".\dist\Uborca.exe",
    ".\dist\Uborca-win-x64.zip",
    ".\dist\Uborca-win-x64.sha256"
)) {
    if (Test-Path $artifact) {
        Remove-Item -LiteralPath $artifact -Force
    }
}

& $python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name Uborca `
    --specpath .\build `
    --workpath .\build `
    --distpath .\dist `
    --collect-all send2trash `
    .\cleaner.py
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Compress-Archive -Path .\dist\Uborca.exe -DestinationPath .\dist\Uborca-win-x64.zip -Force
$hash = (Get-FileHash .\dist\Uborca-win-x64.zip -Algorithm SHA256).Hash
"$hash  Uborca-win-x64.zip" | Set-Content -Encoding ascii .\dist\Uborca-win-x64.sha256

Write-Host "Built: .\dist\Uborca.exe and .\dist\Uborca-win-x64.zip"
