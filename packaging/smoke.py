"""Run the freshly built executables against the demo shop and check what they produce."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
SHOP = ROOT / "examples" / "vulnerable-shop"
TMP = ROOT / "build" / "smoke"


def run(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    print(res.stdout[-2000:], res.stderr[-2000:], sep="\n", flush=True)
    return res


def main() -> int:
    TMP.mkdir(parents=True, exist_ok=True)
    exe = ".exe" if sys.platform == "win32" else ""
    lite = DIST / f"hexforge-map{exe}"

    res = run([str(lite), "--version"])
    assert res.returncode == 0 and "hexforge-map" in res.stdout, "lite --version failed"

    res = run([str(lite), "scan", str(SHOP), "--offline", "-o", str(TMP / "map.html"), "--json", str(TMP / "map.json"),
               "--sarif", str(TMP / "map.sarif"), "--fail-on", "critical"])
    assert res.returncode == 0, "lite scan failed"
    doc = json.loads((TMP / "map.json").read_text(encoding="utf-8"))
    html = (TMP / "map.html").read_text(encoding="utf-8")
    assert doc["score"]["grade"] == "F" and len(doc["routes"]) == 15, doc["score"]
    assert "HexForge Map" in html and "default-src 'none'" in html
    print("lite ok:", doc["score"])

    if sys.platform == "win32":
        app = DIST / "HexForgeMap.exe"
    elif sys.platform == "darwin":
        app = DIST / "HexForge Map.app" / "Contents" / "MacOS" / "HexForge Map"
    else:
        app = DIST / "hexforge-map-gui"
    report = TMP / "gui.json"
    res = run([str(app), "--selftest", str(SHOP), str(report)])
    result = json.loads(report.read_text(encoding="utf-8")) if report.exists() else {}
    print("app:", result)
    assert res.returncode == 0 and result.get("ok"), "desktop app self-test failed"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
