# -*- mode: python ; coding: utf-8 -*-
# Windows Setup Wizard Executable (CyberPortScanner_Setup.exe)

block_cipher = None

a = Analysis(
    ['installer_app.py'],
    pathex=['.'],
    binaries=[],
    datas=[
        ('app.ico', '.'),
        ('build/payload.zip', '.'),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'openpyxl',
        'cryptography',
        'matplotlib',
        'scipy',
        'pandas',
        'sklearn',
        'pytest',
        'scanner',
        'excel_reporter',
        'app',
        'license_manager',
        'license_admin',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='CyberPortScanner_Setup',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='app.ico',
)
