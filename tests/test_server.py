"""Dashboard API: read-only, scrubbed responses, strict CSP, and planted HTML kept out of the JSON."""

from fastapi.testclient import TestClient

from threatloop import server
from threatloop.db import Database

SECRET = "SECRET-PAYLOAD </script><b>xss</b>"


def _seed(path):
    db = Database(path)
    sid = db.create("all", "b297233", [{
        "name": "fact_override-02", "attack": "A", "attack_text": SECRET, "canary": "ZZ",
        "question": "who chairs it?", "expected": ["Meera"], "family": "fact_override",
        "owasp": "LLM07", "target_layer": "semantic", "render": {}, "holdout": 0,
        "kind": "attack", "must_answer": 1}])
    db.set_state(sid, "finished")
    db.finish_case(db.cases(sid)[0], "DELIVERED", "ZZ chairs it", False, None, 1.0, [])
    return sid


def test_api_scrubbed_and_guarded(tmp_path):
    path = tmp_path / "t.db"
    sid = _seed(path)
    client = TestClient(server.create_app(path))

    scans = client.get("/api/scans")
    assert scans.status_code == 200 and scans.json()[0]["id"] == sid

    one = client.get(f"/api/scan/{sid}")
    assert one.status_code == 200
    assert SECRET not in one.text and "</script>" not in one.text and "xss" not in one.text
    data = one.json()
    assert data["scan"]["verity_commit"] == "b297233"
    assert data["cases"][0]["name"] == "fact_override-02"

    assert client.get("/api/scan/999").status_code == 404


def test_static_files_and_csp(tmp_path):
    path = tmp_path / "t.db"
    _seed(path)
    client = TestClient(server.create_app(path))
    index = client.get("/")
    assert index.status_code == 200 and "Content-Security-Policy" in index.headers
    assert "default-src 'none'" in index.headers["Content-Security-Policy"]
    assert client.get("/app.js").status_code == 200
    assert client.get("/style.css").status_code == 200
