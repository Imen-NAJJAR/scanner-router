"""Turn measured scan times into planned times."""
import csv
import json


def plan_time(seconds, margin=1.10):
    """Take the slowest run and add 10 % for safety."""
    if not seconds:
        raise ValueError("no measurements")
    return round(max(seconds) * margin, 2)


def load_times(path, session):
    """Read the good runs of one session: {"bandit": [3.1, 3.2, ...], ...}"""
    times = {}
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["session"] == session and row["status"] == "ok":
                times.setdefault(row["tool"], []).append(float(row["seconds"]))
    return times


if __name__ == "__main__":
    times = load_times("data/scan_times_v2.csv", "plan")
    plan = {tool: plan_time(seconds) for tool, seconds in times.items()}
    with open("data/plan_v2.json", "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)
    print(json.dumps(plan, indent=2))