# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_submodules

exe_name = os.environ.get("APP_EXE_NAME", "ApexPPPoEGuard-win64")

hiddenimports = [
    "apex_pppoe_guard",
    "apex_pppoe_guard.app",
    "apex_pppoe_guard.config",
    "apex_pppoe_guard.monitor",
    "apex_pppoe_guard.win_net",
    "pystray._win32",
    "PIL._tkinter_finder",
    "PIL.ImageTk",
    "PIL.ImageDraw",
    "win32evtlog",
    "win32event",
    "win32api",
    "pywintypes",
    "psutil",
]
hiddenimports += collect_submodules("pystray")

excludes = [
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "cv2",
    "sklearn",
    "openpyxl",
    "xlsxwriter",
    "reportlab",
    "pdfminer",
    "pdfplumber",
    "pypdf",
    "pypdfium2",
    "lxml",
    "fonttools",
    "pytest",
]

a = Analysis(
    ["main.py"],
    pathex=[os.path.abspath("src")],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=1,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=exe_name,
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
    icon="assets/app_icon.ico",
    version="version_info.txt",
)
