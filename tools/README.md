# Repo-local tools (JADX / Apktool)

AMASA automatically detects JADX and Apktool dropped into this folder,
**before** looking on your PATH. No PATH editing needed.

Expected layout (any of these):

```
tools/
  jadx/bin/jadx.bat            (jadx / jadx.cmd / jadx.exe also work)
  jadx-<version>/bin/jadx.bat  (official JADX zip extracted as-is)
  apktool/apktool.bat
  apktool/apktool.jar
  apktool.jar                  (bare jar also works, run via Java)
```

So if you already downloaded the official JADX zip, just extract it here
so `tools/jadx-<version>/bin/jadx.bat` exists. For Apktool, put
`apktool.bat` and `apktool.jar` together in `tools/apktool/`.

On Windows, `powershell -ExecutionPolicy Bypass -File .\install.ps1`
does this download for you into this same `tools/` folder by default
(override with `-ToolsDir`). Java 11+ (64-bit) is still required.

Downloaded tools in this folder are git-ignored; only this README and
`.gitkeep` are tracked. Set `AMASA_TOOLS_DIR` to use a different folder.
