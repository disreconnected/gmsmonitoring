@echo off
setlocal EnableExtensions
cd /d "%~dp0"

call "%~dp0_resolve_python.bat"
if errorlevel 1 (
    call "%~dp0_pause_on_error.bat"
    exit /b 1
)

"%PYTHON%" -c "import curses" >nul 2>&1
if errorlevel 1 (
    echo Installing windows-curses ^(required for the TUI on Windows^)...
    "%PYTHON%" -m pip install windows-curses
    if errorlevel 1 (
        echo ERROR: Failed to install windows-curses.
        call "%~dp0_pause_on_error.bat"
        exit /b 1
    )
)

"%PYTHON%" -c "import stormshield.sns.sslclient" >nul 2>&1
if errorlevel 1 (
    echo Installing stormshield.sns.sslclient ^(Stormshield SSL API^)...
    "%PYTHON%" -m pip install stormshield.sns.sslclient
    if errorlevel 1 (
        echo ERROR: Failed to install stormshield.sns.sslclient.
        call "%~dp0_pause_on_error.bat"
        exit /b 1
    )
)

if not exist "%~dp0stormshield_monitor.ini" (
    if exist "%~dp0stormshield_monitor.ini.example" (
        echo NOTE: Create stormshield_monitor.ini from stormshield_monitor.ini.example
        echo       or pass --user and --password on the command line.
        echo.
    )
)

mode con: cols=120 lines=45 >nul 2>&1
chcp 65001 >nul 2>&1

"%PYTHON%" "%~dp0stormshield_monitor.py" %*
if errorlevel 1 call "%~dp0_pause_on_error.bat"
exit /b %ERRORLEVEL%
