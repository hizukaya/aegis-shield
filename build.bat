@echo off
title AEGIS Shield v2.0 Pro - Build Script
echo ====================================================
echo   Building AEGIS Shield v2.0 Pro (Portable Windows GUI)
echo ====================================================
cd /d "%~dp0"

where go >nul 2>nul
if %errorlevel% neq 0 (
    if exist "%USERPROFILE%\go\bin\go.exe" (
        set "PATH=%USERPROFILE%\go\bin;%PATH%"
    ) else if exist "C:\Program Files\Go\bin\go.exe" (
        set "PATH=C:\Program Files\Go\bin;%PATH%"
    )
)

echo Compiling aegis.exe...
go build -ldflags="-s -w -H windowsgui" -o aegis.exe

if %errorlevel% equ 0 (
    echo.
    echo ====================================================
    echo [SUCCESS] aegis.exe v2.0 Pro built successfully!
    echo File size:
    dir aegis.exe | findstr aegis.exe
    echo ====================================================
) else (
    echo.
    echo [ERROR] Compilation failed. Please check Go installation.
)
echo.
pause
