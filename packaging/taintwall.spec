# PyInstaller spec for the standalone taintwall.exe (one folder: fast start, no unpacking).
#   .venv\Scripts\python -m PyInstaller packaging\taintwall.spec --distpath build\dist --workpath build\pyi
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules

ROOT = Path(SPECPATH).parent
datas = [
    (str(ROOT / "taintwall" / "models" / "*.pkl"), "taintwall/models"),
    (str(ROOT / "taintwall" / "configs" / "*.yaml"), "taintwall/configs"),
    (str(ROOT / "results" / "agentdojo_summary.json"), "results"),
]
binaries, hidden = [], []
# mcp.cli needs the optional typer extra and exits on import; taintwall doesn't use it
hidden += collect_submodules("mcp", filter=lambda n: not n.startswith("mcp.cli"), on_error="ignore")
datas += collect_data_files("mcp")
for pkg in ("agentdojo", "model2vec"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hidden += h
for pkg in ("taintwall", "anthropic", "sklearn", "yaml", "anyio"):
    hidden += collect_submodules(pkg)

a = Analysis(
    [str(ROOT / "packaging" / "taintwall_entry.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden,
    excludes=["torch", "tensorflow", "matplotlib", "tkinter", "IPython", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="taintwall", console=True, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="taintwall", upx=False)
