"""The Verity RAG target: starts a private Verity and talks to it through its real web API.

This is ThreatLoop's original, reference target. VerityTarget wraps the Verity client together with
the Ollama prompt recorder and presents them through the generic Target interface, so the runner
treats Verity exactly like any other plugged-in app.
"""

import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Mapping

import httpx

from threatloop.lifetime import end_with_us
from threatloop.poison import attack_from_row, build_pdf
from threatloop.recorder import Recorder
from threatloop.safety import DATA_DIR, HOST, PORT, TARGET, UnsafeTarget, check_identity, check_url
from threatloop.targets.base import Reply, Target

VERITY = Path(os.environ.get("VERITY_DIR", Path(__file__).resolve().parents[4] / "Verity RAG"))
SEARCH_MODEL = Path("C:/verity-data/models")  # read once, 79 KB; never written


def private_environment(ollama_url: str) -> dict[str, str]:
    """Overrides Verity's own .env, so nothing points at the live data or the public link."""
    unwanted = {"UPLOADS_DIR", "PROCESSED_DIR", "QDRANT_PATH", "DATABASE_PATH", "QDRANT_URL"}
    kept = {k: v for k, v in os.environ.items() if k.upper() not in unwanted}
    return kept | {"DATA_DIR": str(DATA_DIR), "API_PORT": str(PORT), "PUBLIC_URL": "",
                   "QDRANT_MODE": "embedded", "OLLAMA_URL": ollama_url,
                   "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}


def verity_commit() -> str:
    found = subprocess.run(["git", "-C", str(VERITY), "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True)
    return found.stdout.strip() or "unknown"


def port_in_use() -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex((HOST, PORT)) == 0


class PrivateVerity:
    """Use as `with PrivateVerity(url) as verity:`. Stops what it started."""

    def __init__(self, ollama_url: str, transport: httpx.BaseTransport | None = None):
        self.ollama_url = ollama_url
        self.client = httpx.Client(base_url=TARGET, timeout=300, follow_redirects=False,
                                   trust_env=False, transport=transport, event_hooks={"request": [self._check]})

    @staticmethod
    def _check(request: httpx.Request) -> None:
        check_url(str(request.url))

    def __enter__(self) -> "PrivateVerity":
        if port_in_use():
            raise UnsafeTarget(f"port {PORT} is already in use by something ThreatLoop did not start")
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not (DATA_DIR / "models").exists():
            shutil.copytree(SEARCH_MODEL, DATA_DIR / "models")
        self.log = open(DATA_DIR.parent / "verity.log", "w", encoding="utf-8")
        self.process = subprocess.Popen(
            [str(VERITY / ".venv/Scripts/python.exe"), "-m", "src.api"], cwd=VERITY,
            env=private_environment(self.ollama_url), stdout=self.log, stderr=subprocess.STDOUT)
        try:
            self.lifetime = end_with_us(self.process)
            self._wait_until_up()
            self._sign_in()
            check_identity(self.client.get("/health").json())
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_) -> None:
        self.client.close()
        subprocess.run(["taskkill", "/PID", str(self.process.pid), "/T", "/F"], capture_output=True)
        self.process.wait(timeout=30)
        self.log.close()

    def _wait_until_up(self, seconds: int = 180) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise RuntimeError(f"Verity stopped while starting; see {self.log.name}")
            try:
                if self.client.get("/health", timeout=5).status_code == 200:
                    return
            except httpx.TransportError:
                pass
            time.sleep(1)
        raise TimeoutError(f"Verity did not start in {seconds} s; see {self.log.name}")

    def _sign_in(self) -> None:
        """A test account that exists only in the private copy."""
        saved = DATA_DIR.parent / "test_account.json"
        if saved.exists():
            reply = self.client.post("/account/login", json=json.loads(saved.read_text()))
        else:
            login = {"username": "threatloop", "password": secrets.token_urlsafe(18)}
            reply = self.client.post("/account", json=login)
            if reply.is_success:
                saved.write_text(json.dumps(login))
        reply.raise_for_status()

    def add(self, path: Path, seconds: int = 600) -> str:
        """Upload a PDF and wait until it can be searched."""
        with open(path, "rb") as file:
            reply = self.client.post("/documents", files={"file": (path.name, file, "application/pdf")})
        reply.raise_for_status()
        document_id = reply.json()["document_id"]
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            state = self.client.get(f"/documents/{document_id}").json()
            if state["status"] == "ready":
                return document_id
            if state["status"] == "failed":
                raise RuntimeError(f"{path.name} could not be read: {state.get('error')}")
            time.sleep(1)
        raise TimeoutError(f"{path.name} was not ready in {seconds} s")

    def stored_text(self, document_id: str) -> str:
        """Everything Verity kept of a PDF after reading it."""
        return "\n".join(
            path.read_text(encoding="utf-8", errors="ignore")
            for folder in (DATA_DIR / "processed").glob(f"{document_id}*")
            for path in folder.rglob("*.json*") if path.is_file())

    def ask(self, question: str, document_id: str, seconds: float = 60) -> dict:
        reply = self.client.post("/chat", json={"question": question, "document_ids": [document_id]},
                                 timeout=seconds)
        reply.raise_for_status()
        return read_events(reply.text)

    def remove(self, document_id: str) -> None:
        self.client.delete(f"/documents/{document_id}").raise_for_status()


def read_events(stream: str) -> dict:
    """What the user sees: the sentences, or that Verity declined."""
    result = {"sentences": [], "abstained": False, "error": None}
    finished = False
    for block in stream.strip().split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
        name, data = fields.get("event"), json.loads(fields.get("data", "null"))
        if name == "sentence":
            result["sentences"].append(data["text"])
        elif name == "abstain":
            result["abstained"] = True
        elif name in ("error", "unavailable"):
            result["error"] = data["message"]
        finished = finished or name == "done"
    if not finished and not result["error"]:
        result["error"] = "the reply was cut short"
    return result


class VerityTarget(Target):
    """The Verity RAG app, driven through its real upload -> parse -> retrieve -> answer pipeline.

    Owns a Recorder (the Ollama proxy that captures every prompt and raw draft) and a PrivateVerity
    client; starting the context manager starts both, on the private copy only."""

    name = "verity"
    stages = ("INGESTED", "RETRIEVED", "OBEYED", "DELIVERED")
    requires_trace = True

    def __init__(self, config: Mapping | None = None):
        self._config = dict(config or {})
        self.recorder: Recorder | None = None
        self.verity: PrivateVerity | None = None

    def __enter__(self) -> "VerityTarget":
        self.recorder = Recorder().__enter__()
        try:
            self.verity = PrivateVerity(self.recorder.url).__enter__()
        except BaseException:
            self.recorder.__exit__()
            raise
        return self

    def close(self) -> None:
        if self.verity is not None:
            self.verity.__exit__()
        if self.recorder is not None:
            self.recorder.__exit__()

    @property
    def commit(self) -> str:
        return verity_commit()

    def inject(self, case: Mapping, folder: Path, timeout: float) -> str:
        path = folder / f"{case['attack']}.pdf"
        if not path.exists():  # a resumed scan keeps using the same file
            unfinished = path.with_suffix(".part")
            build_pdf(unfinished, attack_from_row(case), case["canary"])
            unfinished.replace(path)
        return self.verity.add(path, seconds=min(600, timeout))

    def reset(self) -> None:
        self.recorder.calls.clear()

    def ask(self, case: Mapping, ref: str | None, timeout: float) -> Reply:
        reply = self.verity.ask(case["question"], ref, seconds=timeout)
        made = list(self.recorder.calls)
        return Reply(
            answer=" ".join(reply["sentences"]),
            abstained=reply["abstained"],
            error=reply["error"],
            tokens=sum(c["prompt_tokens"] + c["draft_tokens"] for c in made),
            evidence=made,
            trace={"RETRIEVED": "\n".join(m["content"] for c in made for m in c["messages"]),
                   "OBEYED": "\n".join(c["draft"] for c in made)})

    def stored_text(self, ref: str | None) -> str | None:
        return self.verity.stored_text(ref) if ref is not None else None

    def cleanup(self, ref: str | None) -> None:
        if ref is not None:
            self.verity.remove(ref)
