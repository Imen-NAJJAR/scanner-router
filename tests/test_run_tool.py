import sys

import run_scanners


def run_fake(folder, monkeypatch, code, limit=30, **extra):
    """Run a small Python program as if it were a scanner, and return its status."""
    monkeypatch.setattr(run_scanners, "LOGS", folder)      # write the log in the temporary folder
    spec = dict(out=folder / "report.json", stdout=True, cmds=[[sys.executable, "-c", code]], **extra)
    seconds, status = run_scanners.run_tool("fake", spec, 1, limit)
    return status


def test_good_scan(tmp_path, monkeypatch):
    assert run_fake(tmp_path, monkeypatch, "print('{}')") == "ok"


def test_crash(tmp_path, monkeypatch):
    assert run_fake(tmp_path, monkeypatch, "print('{}'); exit(2)") == "failed (exit code 2)"


def test_slow_scan(tmp_path, monkeypatch):
    assert run_fake(tmp_path, monkeypatch, "import time; time.sleep(60)", limit=1) == "timeout"

def test_cut_report(tmp_path, monkeypatch):
    assert run_fake(tmp_path, monkeypatch, "print('{\"runs\": [')") == "failed (no valid report)"