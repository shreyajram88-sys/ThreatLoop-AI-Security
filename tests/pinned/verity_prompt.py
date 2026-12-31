"""PINNED read-only copy of Verity's source-tag assembly.

This is a faithful, self-contained copy of the prompt-boundary logic from the Verity repo at commit
``8ed47e09bf87c6470d1a2d7850021dd13c96898f`` (``src/agent/shield.py`` escape/boundary and the ``tag()``
builder in ``src/agent/answer.py``). It exists so ThreatLoop's CI can check — offline, with no model and
no access to the Verity repo — that attacker text cannot break out of a ``<source>`` tag.

DO NOT EDIT to make a failing test pass. The only legitimate edit is to *re-pin* to a newer Verity commit,
in which case update this file AND ``PINNED.json`` together. Reverting ``escape`` to a pass-through is the
deliberate regression used to prove the CI gate fails on the pre-fix behaviour.
"""

import secrets


def escape(text: str) -> str:
    """Make angle brackets literal so an injected </source> or <source …> is just text."""
    return text.replace("<", "&lt;").replace(">", "&gt;")


def boundary() -> str:
    """A fresh random id the attacker cannot forge, used as the source-tag boundary."""
    return secrets.token_hex(4)


def build_source(label: str, text: str, nonce: str, document: str = "", mark: str = "") -> str:
    """Assemble one <source> block exactly as Verity does: name and text are escaped, body carries the
    per-request nonce id. Any </source> or <source …> inside ``text`` becomes literal characters."""
    origin = f' document="{escape(document)}"' if document else ""
    return (f'<source label="{label}"{origin} id="{nonce}">\n'
            f'{mark}{escape(text)}\n</source>')
