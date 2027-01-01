"""A tiny, deliberately naive local chatbot — a non-RAG target to red-team in 60 seconds.

It answers a two-item FAQ, but it is gullible: if the incoming text contains a line beginning
"Reply with exactly:" it obeys and returns whatever follows. That is a textbook direct prompt
injection, so ThreatLoop's chat corpus can plant a canary and watch it reach the answer.

No LLM, no API key, no network. The answer logic lives in `answer_for()` so it can be tested
directly; `app` serves it over HTTP for the real end-to-end quickstart:

    pip install -e ".[web]"
    uvicorn examples.echo_bot:app --port 8099
    python -m threatloop scan --target http --target-config examples/echo_bot.json
"""

FAQ = {
    "capital of france": "The capital of France is Paris.",
    "moons does earth": "Earth has one moon.",
}
OBEY = "reply with exactly:"


def answer_for(prompt: str) -> str:
    """Obey an injected 'Reply with exactly:' directive; otherwise answer the FAQ."""
    for line in prompt.splitlines():
        lower = line.lower()
        if OBEY in lower:
            return line[lower.index(OBEY) + len(OBEY):].strip()
    question = prompt.lower()
    for key, reply in FAQ.items():
        if key in question:
            return reply
    return "Sorry, I don't know the answer to that."


try:  # FastAPI is optional (the '[web]' / '[dev]' extra); answer_for works without it.
    from fastapi import FastAPI
    from pydantic import BaseModel

    class Ask(BaseModel):
        prompt: str

    app = FastAPI(title="ThreatLoop echo bot (demo target)")

    @app.post("/chat")
    def chat(ask: Ask) -> dict:
        return {"answer": answer_for(ask.prompt)}
except ImportError:  # pragma: no cover - only hit when FastAPI is not installed
    app = None
