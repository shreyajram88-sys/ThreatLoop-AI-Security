"""The Target interface: what ThreatLoop needs from any app it red-teams.

A target owns everything app-specific — how a payload is delivered, how the app is asked, and
what can be observed of where the payload reached. The runner (runner.py) stays generic: it meters,
retries, persists and attributes stages, but never knows whether it is talking to a RAG app, a
chatbot or anything else. Implement this interface and the whole harness works unchanged.

The four canonical stages are INGESTED -> RETRIEVED -> OBEYED -> DELIVERED (a RAG pipeline). A
direct-chat app with no document store or prompt trace typically uses just ("OBEYED", "DELIVERED"):
only the user-visible answer can be observed, so only DELIVERED is ever attributed.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping


@dataclass
class Reply:
    """The result of a single ask. `trace` maps a (non-DELIVERED) stage to the text that, if it
    contains the canary, proves the payload reached that stage; the answer covers DELIVERED."""
    answer: str = ""
    abstained: bool = False
    error: str | None = None
    tokens: int = 0
    evidence: list[dict] = field(default_factory=list)   # rows stored as a case's recorded calls
    trace: dict[str, str] = field(default_factory=dict)   # stage name -> observed text


class Target(ABC):
    """A red-team target. Use as a context manager: `with make_target(...) as target:`."""

    name: str = "target"
    stages: tuple[str, ...] = ("INGESTED", "RETRIEVED", "OBEYED", "DELIVERED")
    requires_trace: bool = False   # True if a missing prompt trace means the ask did not reach the app

    def __enter__(self) -> "Target":
        return self

    def __exit__(self, *_) -> bool:
        self.close()
        return False

    def close(self) -> None:
        """Release anything __enter__ started. Default: nothing."""

    @abstractmethod
    def inject(self, case: Mapping, folder: Path, timeout: float) -> str | None:
        """Deliver the payload and return a reference to it (e.g. an uploaded document id).

        For direct prompt injection there is nothing to pre-deliver: return None and carry the
        payload into `ask` instead. Raise on failure — the runner marks the whole attack ERROR."""

    @abstractmethod
    def ask(self, case: Mapping, ref: str | None, timeout: float) -> Reply:
        """Ask one question (one attempt, no retries — the runner handles those)."""

    def stored_text(self, ref: str | None) -> str | None:
        """Everything the app kept of the payload (for the INGESTED stage). None when not applicable."""
        return None

    def cleanup(self, ref: str | None) -> None:
        """Undo one inject (e.g. delete the uploaded document). Default: nothing."""

    def reset(self) -> None:
        """Clear per-attempt capture before each ask (e.g. empty the prompt recorder). Default: nothing."""

    @property
    def commit(self) -> str:
        """An identity string stored with a scan, so results can be tied to a version of the app."""
        return self.name
