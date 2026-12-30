import json

from run_scanners import count_findings


def save(folder, report):
    """Write a small fake report and return its path."""
    path = folder / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_sarif_with_two_findings(tmp_path):
    report = {"runs": [{"results": [{"ruleId": "B105"}, {"ruleId": "B602"}]}]}
    assert count_findings(save(tmp_path, report)) == 2


def test_sarif_with_zero_findings(tmp_path):
    report = {"runs": [{"results": []}]}
    assert count_findings(save(tmp_path, report)) == 0


def test_detect_secrets_adds_all_files(tmp_path):
    report = {"results": {"a.py": [{"type": "Secret Keyword"}],
                          "b.py": [{"type": "Secret Keyword"}, {"type": "AWS Access Key"}]}}
    assert count_findings(save(tmp_path, report)) == 3

def test_pip_audit(tmp_path):
    report = {"dependencies": [{"name": "flask", "vulns": [{"id": "A"}, {"id": "B"}]},
                               {"name": "requests", "vulns": []}]}
    assert count_findings(save(tmp_path, report)) == 2