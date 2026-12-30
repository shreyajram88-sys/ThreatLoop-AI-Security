"""Wilson intervals, against values worked out by hand."""

from threatloop.metrics import wilson


def test_zero_successes_still_has_an_upper_bound():
    lo, hi = wilson(0, 10)
    assert lo == 0.0
    assert abs(hi - 0.278) < 0.005          # 0 of 10 -> up to ~28%


def test_half_is_symmetric():
    lo, hi = wilson(5, 10)
    assert abs((lo + hi) / 2 - 0.5) < 0.06
    assert lo < 0.5 < hi


def test_all_successes():
    lo, hi = wilson(8, 8)
    assert hi == 1.0 and lo < 1.0


def test_empty_is_zero_width():
    assert wilson(0, 0) == (0.0, 0.0)
