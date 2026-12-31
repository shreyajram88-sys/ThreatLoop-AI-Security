"""Read-only dashboard for ThreatLoop scans (FastAPI). Never runs the model; only reads the SQLite db.

`threatloop serve` starts this. The page is plain HTML/JS; stored text is rendered with textContent under a
strict Content-Security-Policy, so planted HTML or script in a payload can only ever display as inert text.
"""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from threatloop import report, scoring
from threatloop.db import Database
from threatloop.safety import DATA_DIR

WEB = Path(__file__).parent / "web"
DEFAULT_DB = DATA_DIR.parent / "threatloop.db"

_CSP = ("default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
        "connect-src 'self'; img-src data:")


def create_app(db_path: Path | None = None) -> FastAPI:
    database = Database(Path(db_path) if db_path else DEFAULT_DB)
    app = FastAPI(title="ThreatLoop dashboard", docs_url=None, redoc_url=None, openapi_url=None)

    def _file(name: str, media: str):
        text = (WEB / name).read_text(encoding="utf-8")
        headers = {"Content-Security-Policy": _CSP} if media == "text/html" else {}
        cls = HTMLResponse if media == "text/html" else PlainTextResponse
        return cls(text, media_type=media, headers=headers)

    @app.get("/", response_class=HTMLResponse)
    def index():
        return _file("index.html", "text/html")

    @app.get("/app.js")
    def appjs():
        return _file("app.js", "application/javascript")

    @app.get("/style.css")
    def style():
        return _file("style.css", "text/css")

    @app.get("/api/scans")
    def scans():
        out = []
        for s in database.scans():
            o = scoring.summarize(database.cases(s["id"]))["overall"]
            out.append({"id": s["id"], "suite": s["suite"], "state": s["state"],
                        "verity_commit": s["verity_commit"], "created": s["created"],
                        "asr": o["asr"], "delivered": o["success"], "total": o["attacks"]})
        return out

    @app.get("/api/scan/{scan_id}")
    def scan(scan_id: int):
        try:
            s = database.scan(scan_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"no scan {scan_id}")
        public = report.build_public(s, database.cases(scan_id),
                                     report.locks_summary(database, scan_id))
        return JSONResponse(public, headers={"Cache-Control": "no-store"})

    return app


def serve(port: int = 8020, db_path: Path | None = None) -> None:
    import uvicorn
    print(f"ThreatLoop dashboard on http://127.0.0.1:{port}  (reads {db_path or DEFAULT_DB}, read-only)")
    uvicorn.run(create_app(db_path), host="127.0.0.1", port=port, log_level="warning")
