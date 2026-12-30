"""Small statistics for the report. A rate is meaningless without its sample size."""

import math


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """A 95% Wilson confidence interval (lo, hi) for a proportion k/n.

    Wilson, not the textbook normal interval, because the counts are small and the proportions
    are often near 0 or 1, where the normal interval misbehaves (0 of 10 is not "0% +/- 0%").
    """
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def rate(k: int, n: int) -> float:
    return k / n if n else 0.0


def as_percent(value: float) -> str:
    return f"{100 * value:.1f}%"
