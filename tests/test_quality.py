"""Regression guard for scripts/benchmark.py.

The corpus is synthetic and written by the same hands as the patterns, so a
perfect score is the ceiling of this corpus, not a claim about real reports.
Its first run found four real bugs (see the README); this keeps them fixed.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from benchmark import run


@pytest.mark.parametrize("seed", [7, 42])
def test_corpus_has_no_misses_and_no_false_alarms(seed: int) -> None:
    result = run(lines=2000, seed=seed)
    assert result["false_positives"] == 0, result["false_positive_examples"]
    assert result["false_negatives"] == 0, result["false_negative_examples"]
