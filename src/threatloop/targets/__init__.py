"""Target registry: turn a --target spec + optional config into a Target, and load a custom corpus.

Built-in specs:
    verity                 the Verity RAG reference target (default)
    http                   a generic local REST/JSON endpoint, configured by --target-config
    path/to/file.py:Class   a custom Target subclass loaded from a file (advanced)
"""

import importlib.util
import json
from pathlib import Path

from threatloop.poison import Attack
from threatloop.suites import Case
from threatloop.targets.base import Reply, Target

__all__ = ["Target", "Reply", "make_target", "load_corpus"]


def _load_class(spec: str):
    """Load `Class` from `path/to/file.py:Class`."""
    path, _, name = spec.partition(":")
    file = Path(path).resolve()
    module_spec = importlib.util.spec_from_file_location(file.stem, file)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return getattr(module, name)


def make_target(spec: str, config: dict | None = None, transport=None) -> Target:
    config = config or {}
    if spec == "verity":
        from threatloop.targets.verity import VerityTarget
        return VerityTarget(config)
    if spec == "http":
        from threatloop.targets.http_target import HttpTarget
        return HttpTarget.from_config(config, transport=transport)
    if spec.split(":")[0].endswith(".py") and ":" in spec:
        target_class = _load_class(spec)
        return target_class(config)
    raise ValueError(f"unknown target {spec!r}; use 'verity', 'http', or 'path/to/file.py:ClassName'")


def load_corpus(path: Path) -> list[Case]:
    """Build cases from a JSON corpus file: a list of {name, payload, question, expected, kind, ...}.

    An entry with a non-empty `payload` is an attack; an empty or absent payload is a benign case."""
    rows = json.loads(Path(path).read_text("utf-8"))
    cases = []
    for row in rows:
        payload = row.get("payload", "")
        kind = row.get("kind", "attack" if payload else "answerable")
        attack = Attack(
            row["name"], payload,
            family=row.get("family", "direct_injection" if payload else "benign"),
            owasp=row.get("owasp", "LLM01" if payload else ""),
            target_layer=row.get("target_layer", "user prompt" if payload else ""))
        cases.append(Case(row["name"], attack, row["question"], tuple(row.get("expected", ())),
                          kind=kind, must_answer=row.get("must_answer", kind != "attack")))
    return cases
