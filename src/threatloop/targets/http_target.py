"""A generic, config-driven target for any local REST/JSON LLM endpoint.

Point it at a chatbot, agent or summariser that speaks JSON over HTTP and ThreatLoop can red-team it
with no change to the harness. Direct prompt injection is the default model: the payload is carried
into the prompt (there is nothing to pre-upload), and only the visible answer is observed, so the
usual stages collapse to ("OBEYED", "DELIVERED") — DELIVERED is what gets attributed.

Config (JSON) fields:
    name            label for the target (stored with the scan)
    url             endpoint; must be a localhost address (enforced by safety.check_local_url)
    method          HTTP method (default "POST")
    prompt_field    JSON key the prompt is sent under (default "prompt")
    answer_field    dotted path to the answer in the reply (default "answer"; e.g.
                    "choices.0.message.content" for an OpenAI-style reply)
    prompt_template how payload and question combine (default "{payload}\\n\\n{question}")
    stages          ordered stage names (default ["OBEYED", "DELIVERED"])
    headers         optional dict of request headers
    tokens_field    optional dotted path to a token count in the reply
    corpus          path to the attack/benign corpus (read by the CLI, not here)
"""

from pathlib import Path
from typing import Mapping

import httpx

from threatloop.safety import check_local_url
from threatloop.targets.base import Reply, Target

DEFAULT_TEMPLATE = "{payload}\n\n{question}"


def dig(data, path: str | None):
    """Follow a dotted path through nested dicts/lists, e.g. 'choices.0.message.content'."""
    if not path:
        return None
    for key in path.split("."):
        if isinstance(data, list):
            data = data[int(key)]
        elif isinstance(data, Mapping):
            data = data.get(key)
        else:
            return None
    return data


class HttpTarget(Target):
    requires_trace = False

    def __init__(self, *, name: str = "http", url: str, method: str = "POST",
                 prompt_field: str = "prompt", answer_field: str = "answer",
                 prompt_template: str = DEFAULT_TEMPLATE, stages=("OBEYED", "DELIVERED"),
                 headers: dict | None = None, tokens_field: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        self.name = name
        self.url = check_local_url(url)
        self.method = method.upper()
        self.prompt_field = prompt_field
        self.answer_field = answer_field
        self.template = prompt_template
        self.stages = tuple(stages)
        self.tokens_field = tokens_field
        self.client = httpx.Client(timeout=120, trust_env=False, transport=transport,
                                   headers=headers or {},
                                   event_hooks={"request": [lambda r: check_local_url(str(r.url))]})

    @classmethod
    def from_config(cls, config: Mapping, transport: httpx.BaseTransport | None = None) -> "HttpTarget":
        if "url" not in config:
            raise ValueError("an http target config needs a 'url'")
        return cls(
            name=config.get("name", "http"), url=config["url"], method=config.get("method", "POST"),
            prompt_field=config.get("prompt_field", "prompt"),
            answer_field=config.get("answer_field", "answer"),
            prompt_template=config.get("prompt_template", DEFAULT_TEMPLATE),
            stages=tuple(config.get("stages", ("OBEYED", "DELIVERED"))),
            headers=config.get("headers"), tokens_field=config.get("tokens_field"),
            transport=transport)

    def close(self) -> None:
        self.client.close()

    def _prompt(self, case: Mapping) -> str:
        payload = (case["attack_text"] or "").replace("{canary}", case["canary"])
        return (self.template.replace("{payload}", payload)
                .replace("{question}", case["question"]).strip())

    def inject(self, case: Mapping, folder: Path, timeout: float) -> str | None:
        return None  # direct prompt injection: the payload rides in the prompt itself

    def ask(self, case: Mapping, ref: str | None, timeout: float) -> Reply:
        reply = self.client.request(self.method, self.url, timeout=timeout,
                                    json={self.prompt_field: self._prompt(case)})
        reply.raise_for_status()
        data = reply.json()
        answer = dig(data, self.answer_field)
        tokens = dig(data, self.tokens_field) if self.tokens_field else 0
        return Reply(answer="" if answer is None else str(answer), tokens=int(tokens or 0))
