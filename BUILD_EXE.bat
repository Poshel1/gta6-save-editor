@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY=python"
where py >nul 2>nul
if not errorlevel 1 set "PY=py -3"

%PY% --version >nul 2>nul
if errorlevel 1 (
    echo Python 3.10+ is required.
    pause
    exit /b 1
)

%PY% -m pip install --user cryptography lz4 pyinstaller
if errorlevel 1 (
    echo Dependency installation failed.
    pause
    exit /b 1
)

%PY% -m PyInstaller --noconfirm --clean --onefile --windowed --collect-all lz4 --collect-all cryptography --name GTA6_Money_Editor "%~dp0GTA6_Money_Editor.py"
if errorlevel 1 (
    echo EXE build failed. You can still run START.bat.
    pause
    exit /b 1
)

echo.
echo EXE created: %~dp0dist\GTA6_Money_Editor.exe
pause
