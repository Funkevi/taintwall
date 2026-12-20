"""Assemble build/taintwall-windows-x64.zip from the PyInstaller output and the docs."""
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
dist = ROOT / "build" / "dist" / "taintwall"
for name, src in [("START_HERE.txt", ROOT / "packaging" / "START_HERE.txt"), ("PROJECT_DETAILS.md", ROOT / "docs" / "PROJECT_DETAILS.md"),
                  ("README.md", ROOT / "README.md"), ("LICENSE", ROOT / "LICENSE")]:
    shutil.copy2(src, dist / name)
out = ROOT / "build" / "taintwall-windows-x64.zip"
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for f in sorted(dist.rglob("*")):
        if f.is_file():
            z.write(f, Path("taintwall") / f.relative_to(dist))
print(f"wrote {out} ({out.stat().st_size / 1e6:.0f} MB)")
