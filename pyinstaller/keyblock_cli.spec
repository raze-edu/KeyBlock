# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller onefile spec for keyblock-cli.exe (console Typer/Rich CLI)."""

import os

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

SRC_PATH = os.path.abspath(os.path.join(SPECPATH, "..", "src"))
ENTRY_SCRIPT = os.path.join(SPECPATH, "entry_cli.py")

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
        "typer",
        "rich",
        *collect_submodules("rich._unicode_data"),
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "PySide6",
        "shiboken6",
    ],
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
    name="keyblock-cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
