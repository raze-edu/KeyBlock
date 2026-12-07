# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller onefile spec for KeyBlock.exe (windowed PySide6 GUI)."""

import os

from PyInstaller.utils.hooks import collect_data_files

SRC_PATH = os.path.abspath(os.path.join(SPECPATH, "..", "src"))
ENTRY_SCRIPT = os.path.join(SPECPATH, "entry_gui.py")

a = Analysis(
    [ENTRY_SCRIPT],
    pathex=[SRC_PATH],
    binaries=[],
    datas=collect_data_files("fido2"),
    hiddenimports=[
        "fido2.client.windows",
        "fido2.hid.windows",
        "fido2.ctap2.extensions",
        "cryptography.hazmat.backends.openssl",
        "PySide6.QtCore",
        "PySide6.QtGui",
        "PySide6.QtWidgets",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="KeyBlock",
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
)
