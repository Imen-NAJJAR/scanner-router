import pytest

from scanner_router.router import route

PLAN = {"gitleaks": 1, "bandit": 4, "codeql": 30, "trivy": 2}
MENU = [[], ["bandit"], ["bandit", "codeql"]]


def choose(budget):
    return route(budget, PLAN, MENU, secrets=["gitleaks"], deps=["trivy"])


def test_no_time():
    assert choose(0) == []


def test_five_seconds():
    assert choose(5) == ["gitleaks", "bandit"]


def test_a_lot_of_time():
    assert choose(100) == ["gitleaks", "bandit", "codeql", "trivy"]


def test_ten_seconds():
    assert choose(10) == ["gitleaks", "bandit", "trivy"]

def test_negative_budget_is_refused():
    with pytest.raises(ValueError):
        choose(-1)