# scanner-router

scanner-router chooses which security scanners to run on Python code when there is only a limited time before a release. It then uses their findings to suggest an action: **approve**, **canary**, **review** or **block**.

> **Status:** work in progress. The scan times and results are being measured again, so the files in `data/` and `figures/` are not final.

## How it works

```text
time budget -> router -> scanners -> risk score -> gate -> action
```

1. **Router:** chooses the scanners that fit in the time budget.
2. **Scanners:** look for problems. Each one works in its own way, so they find different things.
3. **Risk score:** estimates how likely the code is to be vulnerable, based on the code scanners' findings.
4. **Gate:** chooses the action with the lowest expected cost.

| Action | Meaning |
|---|---|
| approve | Release to all users |
| canary | Release to a few users first and watch for problems |
| review | Ask a person to check the code |
| block | Do not release |

The router, risk score and gate are in the notebooks for now. `run_scanners.py` runs the scanners.

## Scanners

| What they look for | Scanners |
|---|---|
| Mistakes in the code | Bandit, CodeQL, Semgrep, Snyk |
| Passwords and keys left in the code | gitleaks, detect-secrets |
| Dependencies with known vulnerabilities | pip-audit, osv-scanner, Trivy |

## Test data

The project is tested on the [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython). It has 1230 small test cases and an answer key that says which ones are really vulnerable, so we can check whether the scanners are right.

## Installation (Windows)

You need Git and Python 3.12. Run these commands in PowerShell.

**1. Download the project and the test data**

```powershell
git clone https://github.com/Imen-NAJJAR/scanner-router
cd scanner-router
git clone https://github.com/OWASP-Benchmark/BenchmarkPython
git -C BenchmarkPython checkout f129148
```

**2. Install the Python packages**

```powershell
py -3.12 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**3. Install the other scanners**

```powershell
.\install_tools.ps1
```

This installs fixed versions of gitleaks, Trivy and osv-scanner, and checks the SHA-256 fingerprint of each download.

**Optional scanners**

- CodeQL (700 MB download): `.\install_tools.ps1 -WithCodeQL`
- Semgrep (version used here: 1.190.0) and Snyk are installed separately.

A scanner that is not installed is skipped.

## Usage

Run the fast scanners:

```powershell
python run_scanners.py --only bandit detect-secrets gitleaks
```

Expected findings on the benchmark: 536 for Bandit, 22 for detect-secrets and 0 for gitleaks.

| Option | Meaning |
|---|---|
| `--only bandit trivy` | Run only these scanners |
| `--timeout 60` | Stop each scanner after 60 seconds |
| `--repeats 3` | Run each scanner 3 times |

| Status | Meaning |
|---|---|
| `ok` | The scanner finished and its report is valid |
| `failed` | The scanner crashed or gave no valid report |
| `timeout` | The scanner was too slow and was stopped |
| `suspicious` | The scanner found nothing, although the benchmark contains problems |

`ok` does not mean that the code is safe. It only means that the scan worked.

## Project files

| Path | Content |
|---|---|
| `run_scanners.py` | Runs the scanners and measures their time |
| `install_tools.ps1` | Installs the scanners that are not Python packages |
| `Step2` to `Step7` notebooks | Scores, risk model, router, gate and stress tests |
| `data/`, `figures/` | Measurements, results and charts |
| `demo/` | A small vulnerable file for the GitHub Actions demo |

## Limitations

- The benchmark is synthetic. The project has not been tested on real projects yet.
- The costs used by the gate are assumptions.
- The first Trivy run of the day can be much slower, because it downloads its vulnerability database.
