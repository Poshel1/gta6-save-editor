@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY=python"
where py >nul 2>nul
if not errorlevel 1 set "PY=py -3"

%PY% --version >nul 2>nul
if errorlevel 1 (
    echo Python 3.10+ is not found.
    echo Install Python from https://www.python.org/downloads/windows/
    echo Enable "Add Python to PATH" during installation, then run this file again.
    pause
    exit /b 1
)

%PY% -c "import cryptography, lz4" >nul 2>nul
if errorlevel 1 (
    echo Installing required libraries...
    %PY% -m pip install --user cryptography lz4
    if errorlevel 1 (
        echo Could not install dependencies. Check Internet access and Python pip.
        pause
        exit /b 1
    )
)

%PY% "%~dp0GTA6_Money_Editor.py"
if errorlevel 1 (
    echo.
    echo The editor stopped with an error.
    pause
)
