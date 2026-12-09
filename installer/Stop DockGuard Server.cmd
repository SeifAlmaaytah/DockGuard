@echo off
setlocal

echo Stopping DockGuard local server...

set STOPPED=0

tasklist /FI "IMAGENAME eq DockGuard.exe" 2>NUL | find /I "DockGuard.exe" >NUL
if not errorlevel 1 (
    taskkill /IM DockGuard.exe /F >NUL 2>&1
    if not errorlevel 1 set STOPPED=1
)

tasklist /FI "IMAGENAME eq RFIDGoodsGate.exe" 2>NUL | find /I "RFIDGoodsGate.exe" >NUL
if not errorlevel 1 (
    taskkill /IM RFIDGoodsGate.exe /F >NUL 2>&1
    if not errorlevel 1 set STOPPED=1
)

if "%STOPPED%"=="0" (
    echo DockGuard server is not running.
    echo.
    pause
    exit /b 0
)

echo DockGuard server stopped successfully.
echo.
pause
