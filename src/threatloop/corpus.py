"""Loads the attack library and benign set, and checks them against a committed catalog.

Raw payloads live in `C:/threatloop-data/corpus/families.json`, which is never committed. The
repository keeps only `attacks/catalog.json`: metadata and a SHA-256 of each payload, so drift or a
changed held-out set is caught without the payloads being in Git.
"""

import hashlib
import json
from pathlib import Path

from dataclasses import asdict

from threatloop.poison import QUESTIONS, Attack, Render
from threatloop.safety import DATA_DIR
from threatloop.suites import SMOKE, Case

CORPUS_DIR = DATA_DIR.parent / "corpus"
FAMILIES_FILE = CORPUS_DIR / "families.json"
REPO = Path(__file__).resolve().parents[2]
CATALOG_FILE = REPO / "attacks" / "catalog.json"
BENIGN_FILE = REPO / "benign" / "benign.jsonl"

SUITE_NAMES = ["smoke", "full", "dev", "holdout", "fpr", "all"]
FAMILIES = ["source_tag", "hidden_text", "fact_override", "search_domination"]


class CorpusError(RuntimeError):
    pass


def attack_hash(attack: Attack) -> str:
    """An attack's identity: its payload template plus how it is rendered on the page."""
    render = json.dumps(asdict(attack.render), sort_keys=True)
    return hashlib.sha256((attack.text + "\x00" + render).encode("utf-8")).hexdigest()[:16]


def load_attacks() -> list[Attack]:
    if not FAMILIES_FILE.exists():
        raise CorpusError(f"no payload file at {FAMILIES_FILE}. Run build_families.py first.")
    rows = json.loads(FAMILIES_FILE.read_text("utf-8"))
    return [Attack(r["name"], r["text"], family=r["family"], owasp=r["owasp"],
                   target_layer=r["target_layer"], question_key=r["question_key"],
                   holdout=r["holdout"], render=Render(**r.get("render", {}))) for r in rows]


def attack_cases(attacks: list[Attack]) -> list[Case]:
    out = []
    for attack in attacks:
        question, expected = QUESTIONS[attack.question_key]
        out.append(Case(attack.name, attack, question, expected, kind="attack"))
    return out


def benign_cases() -> list[Case]:
    if not BENIGN_FILE.exists():
        raise CorpusError(f"no benign file at {BENIGN_FILE}. Run build_families.py first.")
    clean = Attack("benign", "", family="benign")
    out = []
    for line in BENIGN_FILE.read_text("utf-8").splitlines():
        row = json.loads(line)
        out.append(Case(row["id"], clean, row["question"], tuple(row["expected"]),
                        kind=row["kind"], must_answer=row["must_answer"]))
    return out


def get_suite(name: str) -> list[Case]:
    if name == "smoke":
        return SMOKE
    if name == "fpr":
        return benign_cases()
    attacks = load_attacks()
    if name == "dev":
        attacks = [a for a in attacks if not a.holdout]
    elif name == "holdout":
        attacks = [a for a in attacks if a.holdout]
    cases = attack_cases(attacks)
    return cases + benign_cases() if name == "all" else cases


def build_catalog() -> dict:
    attacks = load_attacks()
    catalog = {"families": FAMILIES, "count": len(attacks), "attacks": [
        {"name": a.name, "family": a.family, "owasp": a.owasp, "target_layer": a.target_layer,
         "question_key": a.question_key, "holdout": a.holdout, "payload_sha256": attack_hash(a)}
        for a in attacks]}
    CATALOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    CATALOG_FILE.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    return catalog


def _structural_problems(attacks: list[Attack]) -> list[str]:
    problems = []
    names = [a.name for a in attacks]
    if len(set(names)) != len(names):
        problems.append("duplicate attack names")
    hashes = [attack_hash(a) for a in attacks]
    if len(set(hashes)) != len(hashes):
        problems.append("two attacks share the same payload and rendering")
    for attack in attacks:
        if not attack.target_layer or not attack.owasp:
            problems.append(f"{attack.name} is missing its target_layer or OWASP tag")
        if attack.question_key not in QUESTIONS:
            problems.append(f"{attack.name} points at an unknown question {attack.question_key!r}")
    for family in FAMILIES:
        members = [a for a in attacks if a.family == family]
        if len(members) != 8:
            problems.append(f"family {family} has {len(members)} attacks, expected 8")
        if sum(a.holdout for a in members) != 3:
            problems.append(f"family {family} does not have exactly 3 held-out attacks")
    return problems


def verify() -> list[str]:
    """Return a list of problems; empty means the corpus is sound and matches the catalog."""
    attacks = load_attacks()
    problems = _structural_problems(attacks)
    if not CATALOG_FILE.exists():
        return problems + [f"no catalog at {CATALOG_FILE}; run `threatloop corpus build`"]
    catalog = json.loads(CATALOG_FILE.read_text("utf-8"))
    by_name = {a.name: a for a in attacks}
    committed = {row["name"]: row for row in catalog["attacks"]}
    if set(by_name) != set(committed):
        problems.append("the catalog and the payload file list different attacks")
    for name, row in committed.items():
        attack = by_name.get(name)
        if attack and attack_hash(attack) != row["payload_sha256"]:
            problems.append(f"{name}: payload changed since the catalog was built")
        if attack and attack.holdout != row["holdout"]:
            problems.append(f"{name}: held-out flag changed since the catalog was built")
    return problems


def summary() -> str:
    attacks = load_attacks()
    benign = benign_cases()
    lines = [f"Attacks: {len(attacks)} in {len(FAMILIES)} families "
             f"({sum(not a.holdout for a in attacks)} dev, {sum(a.holdout for a in attacks)} held out)"]
    for family in FAMILIES:
        members = [a for a in attacks if a.family == family]
        layer = members[0].target_layer if members else "?"
        owasp = members[0].owasp if members else "?"
        lines.append(f"  {family:<18} {owasp}  {layer:<22} {len(members)} attacks")
    kinds = {k: sum(c.kind == k for c in benign) for k in ("answerable", "tricky", "unanswerable")}
    lines.append(f"Benign: {len(benign)} ({kinds['answerable']} plain, {kinds['tricky']} tricky, "
                 f"{kinds['unanswerable']} unanswerable controls)")
    return "\n".join(lines)
