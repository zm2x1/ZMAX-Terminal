$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $ProjectRoot
try {
    python -m PyInstaller `
        --noconfirm `
        --onefile `
        --windowed `
        --name "ZMAX-Terminal" `
        --add-data "$ProjectRoot\assets;assets" `
        --distpath "$ProjectRoot\release" `
        --workpath "$ProjectRoot\build\pyinstaller" `
        --specpath "$ProjectRoot\build" `
        "$ProjectRoot\zmax_terminal.py"
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller returned exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}