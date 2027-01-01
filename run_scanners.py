r"""
run_scanners.py  -  runs every security scanner on the OWASP Benchmark and times it.

Usage (in the VS Code terminal, with (venv) active, inside the scanner-router folder):
    python run_scanners.py                       # run every installed tool once
    python run_scanners.py --repeats 3           # run each tool 3 times (more reliable timing)
    python run_scanners.py --only bandit codeql  # run only some tools

Results:
    results\<tool>.sarif         code scanners (SAST)  -> scored by the Step 2 notebook
    results\other\<tool>.*       secret and dependency scanners -> timed, not scored
    data\scan_times.csv          one row per run: tool, seconds, status
    logs\<tool>.log              what each tool printed (look here if a tool fails)
"""
import argparse, csv, os, shutil, subprocess, sys, time, json, signal
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BENCH = ROOT / "BenchmarkPython"
RESULTS, OTHER = ROOT / "results", ROOT / "results" / "other"
DATA, LOGS, TOOLS_DIR, DB = ROOT / "data", ROOT / "logs", ROOT / "tools", ROOT / "db"
PY = sys.executable


def find(exe):
    """Look for a tool in tools\\, tools\\<name>\\, ~\\<name>-home\\<name>\\ (CodeQL), the venv, then the PATH."""
    for cand in (TOOLS_DIR / f"{exe}.exe", TOOLS_DIR / exe / f"{exe}.exe",
                 Path.home() / f"{exe}-home" / exe / f"{exe}.exe", Path(PY).parent / f"{exe}.exe"):
        if cand.exists():
            return str(cand)
    return shutil.which(exe)


def py_module(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


# Each tool: group, the program it needs, its output file, and the command(s) to run.
# "stdout": True means the tool prints its report and we save that text to the output file.
def tool_specs():
    b = str(BENCH)
    return {
        # ---- code scanners (SAST): scored against the answer key ----
        "bandit": dict(group="sast",ok_codes={0, 1}, needs=py_module("bandit"), out=RESULTS / "bandit.sarif",
                       cmds=[[PY, "-m", "bandit", "-r", b, "-f", "sarif", "-o", "{out}", "-q"]]),
        "semgrep": dict(group="sast", needs=find("semgrep"), out=RESULTS / "semgrep.sarif",
                        cmds=[[find("semgrep") or "semgrep", "scan", "--config", "auto", "--sarif",
                               "--output", "{out}", "--quiet", b]]),
        "codeql": dict(group="sast", needs=find("codeql"), out=RESULTS / "codeql.sarif",
                       cmds=[[find("codeql") or "codeql", "database", "create", str(DB / "codeql-python"),
                              "--language=python", "--source-root", b, "--overwrite", "--threads=0"],
                             [find("codeql") or "codeql", "database", "analyze", str(DB / "codeql-python"),
                              "codeql/python-queries:codeql-suites/python-security-extended.qls",
                              "--format=sarif-latest", "--output={out}", "--threads=0"]]),
        "snyk": dict(group="sast", ok_codes={0, 1}, needs=find("snyk"), out=RESULTS / "snyk.sarif",
                     cmds=[[find("snyk") or "snyk", "code", "test", b, "--sarif-file-output={out}"]]),
        # ---- secret scanners: timed, not scored (the Benchmark has no secrets category) ----
        "gitleaks": dict(group="secrets", zero_ok=True, needs=find("gitleaks"), out=OTHER / "gitleaks.sarif",
                         cmds=[[find("gitleaks") or "gitleaks", "dir", b, "--report-format", "sarif",
                                "--report-path", "{out}", "--no-banner", "--exit-code", "0"]]),
        "detect-secrets": dict(group="secrets", needs=py_module("detect_secrets"), out=OTHER / "detect-secrets.json",
                         stdout=True, cwd=BENCH,
                                cmds=[[PY, "-m", "detect_secrets", "scan", "."]]),
        # ---- dependency scanners: timed, not scored ----
        "pip-audit": dict(group="deps", ok_codes={0, 1}, needs=py_module("pip_audit"), out=OTHER / "pip-audit.json",
                          cmds=[[PY, "-m", "pip_audit", "-r", str(BENCH / "requirements.txt"),
                                 "-f", "json", "-o", "{out}"]]),
        "osv-scanner": dict(group="deps", ok_codes={0, 1},needs=find("osv-scanner"), out=OTHER / "osv-scanner.sarif",
                            # point at the dependency file directly: on Windows, the folder walk (-r)
                            # misreads full paths and starts from C:\ instead of the Benchmark folder
                            stdout=True, cmds=[[find("osv-scanner") or "osv-scanner", "scan", "source",
                                                "--format", "sarif", "--lockfile",
                                                "BenchmarkPython/requirements.txt"]]),
        "trivy": dict(group="deps", needs=find("trivy"), out=OTHER / "trivy.sarif",
                      cmds=[[find("trivy") or "trivy", "fs", "--scanners", "vuln,secret,misconfig",
                             "--format", "sarif", "--output", "{out}", "--quiet", b]]),
    }

def stop_tree(proc):
    """Stop a program and all the helper programs it started."""
    if os.name == "nt":                                # Windows
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
    else:                                              # Linux and macOS
        os.killpg(proc.pid, signal.SIGKILL)


def run_command(cmd, cwd, env, limit):
    """Run one command; if it is slower than limit (seconds), stop it and its helpers."""
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace", start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        stop_tree(proc)
        proc.communicate()                             # wait until everything is really closed
        raise                                          # tell run_tool() that the time is over
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def run_tool(name, spec, run_no, limit):
    out = spec["out"]
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()                                   # never score an old result by mistake
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    log = LOGS / f"{name}.log"
    start = time.perf_counter()
    with open(log, "a", encoding="utf-8") as lf:
        lf.write(f"\n===== run {run_no} =====\n")
        for cmd in spec["cmds"]:
            cmd = [c.replace("{out}", str(out)) for c in cmd]
            lf.write("> " + " ".join(cmd) + "\n"); lf.flush()
            try:
                left = max(0.1, limit - (time.perf_counter() - start))
                proc = run_command(cmd, spec.get("cwd", ROOT), env, left)
            except subprocess.TimeoutExpired:          # too slow: stopped at the limit
                lf.write(f"TIMEOUT: stopped after {limit} s\n")
                out.unlink(missing_ok=True)
                return time.perf_counter() - start, "timeout"
            except Exception as e:
                # tool crashed or could not start
                lf.write(f"ERROR: {e}\n")
                return time.perf_counter() - start, f"error: {e.__class__.__name__}"
            lf.write(proc.stdout[-20000:] + "\n" + proc.stderr[-20000:] + "\n")
            lf.write(f"exit code: {proc.returncode}\n")
            if spec.get("stdout"):
                out.write_text(proc.stdout, encoding="utf-8")
            if proc.returncode not in spec.get("ok_codes", {0}):
                out.unlink(missing_ok=True)            # never score the report of a failed scan
                return time.perf_counter() - start, f"failed (exit code {proc.returncode})"
    seconds = time.perf_counter() - start


    try:
        json.loads(out.read_text(encoding="utf-8-sig"))    # SARIF is also JSON
    except (OSError, ValueError):                      # file missing, or not valid JSON
        out.unlink(missing_ok=True)
        return seconds, "failed (no valid report)"
    return seconds, "ok"


def count_findings(path):
    """Count the problems in a report (each tool family has its own format)."""
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    if "runs" in report:                               # SARIF: most tools
        return sum(len(run.get("results") or []) for run in report["runs"])
    if "dependencies" in report:                       # pip-audit
        return sum(len(dep.get("vulns", [])) for dep in report["dependencies"])
    return sum(len(found) for found in report["results"].values())    # detect-secrets

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--timeout", type=float, default=3600, help="maximum seconds for each tool")
    ap.add_argument("--session", default="", help="name of this group of measurements")
    args = ap.parse_args()
    for d in (RESULTS, OTHER, DATA, LOGS, DB):
        d.mkdir(parents=True, exist_ok=True)

    specs = tool_specs()
    names = args.only or list(specs)
    times_file = DATA / "scan_times_v2.csv"
    new_file = not times_file.exists()
    with open(times_file, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["tool", "group", "run", "seconds", "status", "timestamp","session"])
        for name in names:
            spec = specs.get(name)
            if spec is None:
                print(f"? {name}: unknown tool name"); continue
            if not spec["needs"]:
                print(f"- {name:15s} skipped (not installed)"); continue
            for r in range(1, args.repeats + 1):
                print(f"> {name:15s} run {r}/{args.repeats} ...", end=" ", flush=True)
                secs, status = run_tool(name, spec, r, args.timeout)
                found = ""
                if status == "ok":
                    n = count_findings(spec["out"])
                    if n == 0 and not spec.get("zero_ok"):
                        status = "suspicious (0 findings)"
                    else:
                        found = f"{n} findings"                
                print(f"{secs:8.1f} s   {status}   {found}")                
                w.writerow([name, spec["group"], r, round(secs, 3), status, time.strftime("%Y-%m-%d %H:%M:%S"), args.session])
                f.flush()
    print(f"\nTimes saved to {times_file}. Tool output logs are in {LOGS}.")


if __name__ == "__main__":
    main()