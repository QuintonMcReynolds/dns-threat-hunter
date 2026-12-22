"""Scores how much a name looks machine-generated.

Malware often invents hundreds of names a day (a domain generation algorithm, or DGA). This
compares how common each three-letter sequence is in malware names and in ordinary ones. The
tables come from scripts/train_dga.py; accuracy is in docs/accuracy.md.
"""

import json
from functools import lru_cache
from pathlib import Path

MIN_LENGTH = 7  # shorter names carry too little signal


@lru_cache(maxsize=1)
def model() -> dict:
    return json.loads(Path(__file__).with_name("dga_model.json").read_text())


def trigrams(label: str) -> list[str]:
    padded = f"^{label}$"
    return [padded[i : i + 3] for i in range(len(padded) - 2)]


def score(label: str, tables: dict | None = None) -> float:
    """Average log-ratio per sequence. Above 0 leans malware."""
    weights = (tables or model())["weights"]
    grams = trigrams(label)
    return sum(weights.get(g, 0) for g in grams) / (100 * len(grams))


def looks_generated(label: str) -> bool:
    if len(label) < MIN_LENGTH or label.startswith("xn--"):
        return False
    return score(label) >= model()["threshold"]
