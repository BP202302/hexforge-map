import copy

from hexforge_map.enrich import apply

from .conftest import SHOP


def test_review_merge(shop_doc):
    doc = copy.deepcopy(shop_doc)
    first = doc["findings"][0]["id"]
    review = {
        "summary": "ok",
        "dismiss": [{"id": first, "reason": "dev only"}],
        "add": [
            {"title": "real", "severity": "high", "file": "api/src/routes/orders.js", "line": 6,
             "evidence": 'router.post("/:id/refund"'},
            {"title": "made up", "severity": "critical", "file": "api/src/server.js", "line": 2,
             "evidence": "totallyNotInTheFile()"},
            {"title": "escape", "severity": "high", "file": "../../etc/passwd", "line": 1, "evidence": "root"},
        ],
        "threats": [{"title": "t", "path": ["actor:internet", "service:api", "nope"], "findings": [first, "Z9"]}],
    }
    out = apply(doc, review, SHOP)
    ids = {f["id"]: f for f in out["findings"]}
    assert ids[first]["status"] == "dismissed"
    added = [f for f in out["findings"] if f["source"] == "agent"]
    assert [f["title"] for f in added] == ["real"]
    assert len(out["review"]["rejected"]) == 2
    t = out["review"]["threats"][0]
    assert t["path"] == ["actor:internet", "service:api"] and t["findings"] == [first]


def test_dismiss_needs_reason(shop_doc):
    doc = copy.deepcopy(shop_doc)
    fid = doc["findings"][0]["id"]
    out = apply(doc, {"dismiss": [{"id": fid}]}, SHOP)
    assert {f["id"]: f for f in out["findings"]}[fid]["status"] == "open"
