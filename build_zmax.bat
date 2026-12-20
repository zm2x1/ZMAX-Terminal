@echo off
setlocal
cd /d "%~dp0"
python -m PyInstaller --noconfirm --onefile --windowed --name "ZMAX-Terminal" --add-data "%~dp0assets;assets" --distpath "%~dp0release" --workpath "%~dp0build\pyinstaller" --specpath "%~dp0build" "%~dp0zmax_terminal.py"
if errorlevel 1 (
    echo Build failed. Check that Python, PySide6, and PyInstaller are installed.
    pause
    exit /b 1
)
echo Build complete: release\ZMAX-Terminal.exe
pause