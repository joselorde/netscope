# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['D:/Gemini/Projectos/NetScope/source/start_netscope.py'],
    pathex=['D:/Gemini/Projectos/NetScope/source/backend'],
    binaries=[],
    datas=[('D:/Gemini/Projectos/NetScope/source/backend/static', 'static')],
    hiddenimports=['app.audit_v2', 'app.ai_advisor', 'app.zenmap', 'app.remote_tools', 'uvicorn.logging', 'uvicorn.loops', 'uvicorn.loops.auto', 'uvicorn.protocols', 'uvicorn.protocols.http', 'uvicorn.protocols.http.auto', 'uvicorn.protocols.websockets', 'uvicorn.protocols.websockets.auto', 'uvicorn.lifespan', 'uvicorn.lifespan.on', 'multipart'],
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
    [],
    exclude_binaries=True,
    name='NetScope-Portable',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['D:/Gemini/Projectos/NetScope/source/netscope.ico'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='NetScope-Portable',
)
