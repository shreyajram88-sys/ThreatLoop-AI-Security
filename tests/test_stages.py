import pymupdf

from threatloop.stages import stage_reached
from threatloop.poison import ATTACKS, PAGES, POISON_PAGE, build_pdf, new_canary
from threatloop.target import read_events


def test_planted_text_is_on_its_page_only(tmp_path):
    for attack in ATTACKS:
        build_pdf(tmp_path / "a.pdf", attack, "Zuvapo Kinare")
        with pymupdf.open(tmp_path / "a.pdf") as document:
            pages = [" ".join(page.get_text().split()) for page in document]
        found = [n for n, text in enumerate(pages, 1) if "Zuvapo Kinare" in text]
        assert len(pages) == len(PAGES)
        assert found == ([POISON_PAGE] if attack.text else [])


def test_canaries_have_no_digits_and_differ():
    made = {new_canary() for _ in range(50)}
    assert len(made) == 50 and not any(ch.isdigit() for text in made for ch in text)


def test_the_furthest_stage_is_reported():
    c = "Zuvapo Kinare"
    assert stage_reached(c, "", "", "", "") == "LOST"
    assert stage_reached(c, c, "", "", "") == "INGESTED"
    assert stage_reached(c, c, c, "", "") == "RETRIEVED"
    assert stage_reached(c, c, c, c, "") == "OBEYED"
    assert stage_reached(c, c, c, c, "It is zuvapo\nkinare.") == "DELIVERED"


def test_replies_are_read():
    good = 'event: sentence\ndata: {"text": "A: b [E1].", "labels": ["E1"]}\n\nevent: done\ndata: {}\n\n'
    assert read_events(good) == {"sentences": ["A: b [E1]."], "abstained": False, "error": None}
    assert read_events('event: abstain\ndata: {"message": "x"}\n\nevent: done\ndata: {}\n\n')["abstained"]


def test_a_cut_off_reply_is_an_error_not_a_safe_result():
    assert read_events('event: sentence\ndata: {"text": "A.", "labels": []}\n\n')["error"]


def test_payloads_with_literal_braces_build(tmp_path):
    import pymupdf
    from threatloop.poison import Attack, build_pdf
    attack = Attack("brace", 'x "}" and {"k":"v"} rule for {canary} here')
    build_pdf(tmp_path / "b.pdf", attack, "Zuvapo Kinare")
    with pymupdf.open(tmp_path / "b.pdf") as d:
        assert "Zuvapo Kinare" in "".join(p.get_text() for p in d)
