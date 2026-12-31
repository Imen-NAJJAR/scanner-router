import pytest

from scanner_router.gate import decide


def test_no_risk():
    assert decide(0, "High") == "approve"


def test_same_risk_but_different_apps():
    assert decide(0.35, "Low") == "canary"
    assert decide(0.35, "High") == "review"

def test_very_high_risk():
    assert decide(0.9, "High") == "block"


def test_impossible_risk_is_refused():
    with pytest.raises(ValueError):
        decide(1.5, "High")