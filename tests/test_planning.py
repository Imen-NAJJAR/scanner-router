import pytest

from scanner_router.planning import load_times, plan_time


def test_uses_the_slowest_run():
    assert plan_time([10, 10, 50, 10]) == 55


def test_no_measurements():
    with pytest.raises(ValueError):
        plan_time([])


def test_load_times_keeps_only_good_runs_of_the_session(tmp_path):
    path = tmp_path / "times.csv"
    path.write_text("tool,seconds,status,session\n"
                    "bandit,3.0,ok,plan\n"
                    "bandit,9.0,timeout,plan\n"
                    "bandit,5.0,ok,try\n", encoding="utf-8")
    assert load_times(path, "plan") == {"bandit": [3.0]}

def test_two_slow_runs():
    assert plan_time([10, 20, 10, 100]) == 110