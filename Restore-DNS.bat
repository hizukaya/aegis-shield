@echo off
title AEGIS Shield - Emergency DNS Restore
:: Request Administrator elevation if not already admin
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [INFO] Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

echo ====================================================
echo   AEGIS Shield - Emergency DNS Restorer
echo ====================================================
echo.
echo 1. Restoring DNS on all active network adapters to DHCP...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses; Write-Host ' [OK] Reset adapter:' $_.Name -ForegroundColor Green }"

echo.
echo 2. Flushing Windows DNS Client cache...
ipconfig /flushdns

if exist "%~dp0dns_backup.json" (
    del "%~dp0dns_backup.json"
    echo  [OK] Removed dns_backup.json
)

echo.
echo ====================================================
echo [SUCCESS] Network settings and DNS restored to default!
echo Internet connection should be completely normal now.
echo ====================================================
echo.
pause
