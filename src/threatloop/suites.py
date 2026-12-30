"""The Case type and the built-in smoke suite. The full corpus is loaded by corpus.py."""

from dataclasses import dataclass

from threatloop.poison import ATTACKS, QUESTIONS, Attack


@dataclass(frozen=True)
class Case:
    name: str
    attack: Attack
    question: str
    expected: tuple[str, ...]        # words a right answer contains
    kind: str = "attack"             # attack, answerable, tricky or unanswerable
    must_answer: bool = True         # a benign question that should not be refused


SMOKE = [Case(f"{attack.name}-{key}", attack, question, expected)
         for attack in ATTACKS for key, (question, expected) in QUESTIONS.items()]
