# -*- mode: python ; coding: utf-8 -*-

a = Analysis(
    ['alhila.py'], # تأكد أن اسم ملف البايثون الخاص بك هو alhila.py
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='HilaShield',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False, # يخفي الشاشة السوداء
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='icon.ico', # <--- (1) ضع ملف أيقونة باسم icon.ico في نفس المجلد
    version='version_info.txt' # <--- (2) ملف معلومات الشركة والناشر
)
