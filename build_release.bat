@echo off
cd /d "%~dp0"
title CyberPort Scanner Enterprise - Full Release & Setup Build

echo ================================================================
echo   CyberPort Scanner Enterprise - Release & Setup Builder
echo ================================================================
echo.

echo [1/4] Cleaning old build artifacts...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist release rmdir /s /q release

echo [2/4] Building CyberPortScanner (--onedir: EXE + DLL modules)...
pyinstaller --clean CyberPortScanner.spec
if errorlevel 1 (
    echo [!] CyberPortScanner build failed!
    pause
    exit /b 1
)

echo [3/4] Packaging onedir payload and building Windows Setup.exe...
python -c "import os, zipfile; os.makedirs('build', exist_ok=True); src='dist/CyberPortScanner'; zf=zipfile.ZipFile('build/payload.zip','w',zipfile.ZIP_DEFLATED); [zf.write(os.path.join(r,f), os.path.relpath(os.path.join(r,f), src)) for r,_,fs in os.walk(src) for f in fs]; zf.close(); print('payload.zip created')"
if errorlevel 1 (
    echo [!] Failed to create payload.zip!
    pause
    exit /b 1
)

pyinstaller --clean CyberPortScanner_Setup.spec
if errorlevel 1 (
    echo [!] Setup.exe build failed!
    pause
    exit /b 1
)

echo [4/4] Building HQ Admin Tool (LicenseManager.exe)...
pyinstaller --clean LicenseManager.spec
if errorlevel 1 (
    echo [!] LicenseManager build failed!
    pause
    exit /b 1
)

echo.
echo [*] Organizing release folders...
mkdir "release\Client_Release"
mkdir "release\HQ_Admin_Only"

copy /y "dist\CyberPortScanner_Setup.exe" "release\Client_Release\CyberPortScanner_Setup.exe" >nul
copy /y "README.md" "release\Client_Release\README.md" >nul

copy /y "dist\LicenseManager.exe" "release\HQ_Admin_Only\LicenseManager.exe" >nul
if exist "admin_keys\private_key.pem" copy /y "admin_keys\private_key.pem" "release\HQ_Admin_Only\private_key.pem" >nul

echo.
echo ================================================================
echo   BUILD COMPLETE!
echo   - Client Installer : release\Client_Release\CyberPortScanner_Setup.exe
echo   - HQ Admin Tool    : release\HQ_Admin_Only\LicenseManager.exe
echo     (WARNING: Keep HQ_Admin_Only and private_key.pem INTERNAL ONLY!)
echo ================================================================
echo.
pause
