# -*- mode: python ; coding: utf-8 -*-
# HQ Admin Tool - LicenseManager.exe (Internal Use Only)

block_cipher = None

a = Analysis(
    ['license_admin.py'],
    pathex=['.'],
    binaries=[],
    datas=[
        ('app.ico', '.'),
    ],
    hiddenimports=[
        'cryptography',
        'cryptography.hazmat.primitives.asymmetric.ed25519',
        'cryptography.hazmat.primitives.serialization',
        'license_manager',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'openpyxl',
        'matplotlib',
        'scipy',
        'pandas',
        'sklearn',
        'pytest',
        'scanner',
        'excel_reporter',
        'app',
        'installer_app',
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
    name='LicenseManager',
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
