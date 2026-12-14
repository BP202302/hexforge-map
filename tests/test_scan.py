import json

from hexforge_map.detect import deps
from hexforge_map.graph import score
from hexforge_map.model import Finding
from hexforge_map.render.html import render_html
from hexforge_map.render.reports import render_markdown, render_sarif
from hexforge_map.scan import scan


def test_shop_map_shape(shop_doc):
    d = shop_doc
    assert d["schema"] == "hexforge-map/1"
    kinds = {c["kind"] for c in d["components"]}
    assert {"actor", "entry", "service", "data", "secret", "external"} <= kinds
    ids = {c["id"] for c in d["components"]}
    for e in d["edges"]:
        assert e["source"] in ids and e["target"] in ids
    for f in d["findings"]:
        assert f["component"] in ids
    assert d["score"]["grade"] in {"D", "F"}


def test_shop_expected_findings(shop_doc):
    rules = {(f["rule_id"], f["file"]) for f in shop_doc["findings"]}
    assert ("sql-template-literal", "api/src/server.js") in rules
    assert ("ssrf", "api/src/server.js") in rules
    assert ("path-traversal", "api/src/routes/products.js") in rules
    assert ("xss-react", "web/src/Review.jsx") in rules
    # Orders are mounted behind requireAuth, so they must not be flagged as open.
    open_paths = {r["path"] for r in shop_doc["routes"] if r["auth"] == "no"}
    assert "/api/orders/:id/refund" not in open_paths
    assert "/api/users/:id" in open_paths


def test_no_secret_value_leaks_into_outputs(shop_doc):
    env = (shop_doc_root := __import__("tests.conftest", fromlist=["SHOP"]).SHOP) / "api" / ".env"
    secrets = [line.split("=", 1)[1].strip() for line in env.read_text().splitlines() if "=" in line]
    blob = json.dumps(shop_doc) + render_html(shop_doc) + render_markdown(shop_doc) + json.dumps(render_sarif(shop_doc))
    for value in secrets:
        assert value not in blob


def test_html_escapes_hostile_input(make_repo):
    evil = "</script><img src=x onerror=alert(1)>"
    root = make_repo({"server.js": f'const app = require("express")();\napp.get("/x{evil}", (q, s) => s.end());\n'})
    doc = scan(root, offline=True, name=f"demo{evil}")
    html = render_html(doc)
    assert "<img src=x" not in html
    assert html.count("</script>") == html.count("<script")
    assert "Content-Security-Policy" in html


def test_sarif_shape(shop_doc):
    s = render_sarif(shop_doc)
    assert s["version"] == "2.1.0"
    run = s["runs"][0]
    assert run["tool"]["driver"]["name"] == "HexForge Map"
    assert len(run["results"]) == sum(1 for f in shop_doc["findings"] if f["status"] == "open")
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] and loc["region"]["startLine"] >= 1


def test_grade_bands():
    def f(sev, conf="high"):
        return Finding("r", "t", sev, ["I"], "a", 1, "", "", "", conf)
    assert score([])["grade"] == "A"
    assert score([f("low")])["grade"] == "B"
    assert score([f("high"), f("high")])["grade"] == "C"
    assert score([f("critical"), f("critical")])["grade"] == "F"


def test_osv_mocked(monkeypatch):
    def fake_post(url, payload, timeout):
        assert url == deps.OSV_BATCH
        return {"results": [{"vulns": [{"id": "GHSA-xxxx"}]}, {}]}

    def fake_get(url, timeout):
        return {"summary": "Prototype pollution", "database_specific": {"severity": "HIGH"}}

    monkeypatch.setattr(deps, "_post", fake_post)
    monkeypatch.setattr(deps, "_get", fake_get)
    found, status = deps.check_dependencies([("npm", "lodash", "4.17.15", "package.json"),
                                             ("npm", "left-pad", "1.3.0", "package.json")])
    assert status.startswith("checked 2")
    assert len(found) == 1 and found[0].severity == "high" and found[0].source == "osv"


def test_osv_unreachable(monkeypatch):
    import urllib.error

    def boom(*a, **k):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(deps, "_post", boom)
    found, status = deps.check_dependencies([("PyPI", "flask", "2.0.1", "requirements.txt")])
    assert found == [] and "skipped" in status
