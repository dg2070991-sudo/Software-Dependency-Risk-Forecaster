# DepRisk — Software Dependency Risk Forecaster

DepRisk is a Flask-based dependency risk analysis application for the RMIPR
project **Software Dependency Risk Forecaster**. It reads a `requirements.txt`
file, checks package metadata on PyPI, checks the installed version against
OSV.dev, and produces separate update-change risk and security-exposure scores.

The application is designed for a local faculty demonstration and stores scan
history in SQLite.

## Features

- Upload and validate a `requirements.txt` file (`.txt`, maximum 5 MB).
- Parse PEP 508 requirements while ignoring comments, include flags, editable
  installs, and invalid lines.
- Read UTF-8 and UTF-16 requirements files.
- Look up the latest version for each package on PyPI.
- Query OSV.dev for known vulnerabilities affecting the exact pinned version.
- Deduplicate OSV advisories using their aliases.
- Extract OSV severity and fixed-version guidance.
- Calculate separate per-dependency scores:
  - **Update Change Risk** from semantic version distance.
  - **Security Exposure** from known OSV severity.
- Calculate overall project scores and risk levels.
- Generate recommendations without claiming an upgrade is guaranteed safe.
- Save scans and dependency details in SQLite.
- Browse scan history, search by project/file/package, filter, and sort.
- Open a detailed report with dependency findings, advisories, and fixed-version
  suggestions.
- Export the current report as CSV.
- Handle unavailable PyPI/OSV responses and unavailable packages gracefully.

## Screens

| Route | Purpose |
| --- | --- |
| `/` | Dashboard, upload flow, summary, recent scans |
| `/history` | Saved-scan history, search, filters, sorting |
| `/history?scan_id=<id>` | Detailed scan report |

The active interface uses a white/light cybersecurity theme, the DepRisk name,
and a local logo at `static/img/rmipr-logo.svg`.

## Risk model

### Update Change Risk

This score estimates the friction of moving from the pinned version to the
latest PyPI version:

| Version change | Score |
| --- | ---: |
| Patch | 10 |
| Minor | 35 |
| Major | 65 |
| Already current | 0 |

The overall update score is the mean of the known dependency update scores.
This is a transparent heuristic, **not** a compatibility test or a learned
probability.

### Security Exposure

Each unique OSV advisory contributes a severity weight:

| Severity | Weight |
| --- | ---: |
| Critical | 50 |
| High | 35 |
| Medium | 20 |
| Low | 10 |
| Unknown | 15 |

The per-dependency security score is capped at 100. The overall security score
is the mean of the known dependency security scores.

### Risk bands

| Score | Level |
| --- | --- |
| 75–100 | Critical |
| 50–74.99 | High |
| 25–49.99 | Medium |
| 0–24.99 | Low |

A dependency with only a version range, or without a usable exact pin, cannot
have its installed version verified. Its security exposure is reported as not
checked rather than guessed.

## Installation

### Windows PowerShell

```powershell
cd D:\Software-Dependency-Risk-Forecaster
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

### macOS / Linux

```bash
cd Software-Dependency-Risk-Forecaster
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>.

The app requires internet access for PyPI and OSV.dev. Google Fonts and the
Tailwind CDN are also loaded from the network; the application remains usable
if those presentation assets are unavailable, but typography may fall back.

## Faculty demonstration flow

1. Start the app and open the dashboard.
2. Explain that dependency risk has two separate dimensions: update/change risk
   and known security exposure.
3. Upload `demo_requirements.txt`. It is demonstration data with intentionally
   older version pins.
4. Wait for the PyPI and OSV checks to finish.
5. Show the dashboard summary scores and dependency findings.
6. Open the full report from the dashboard or History.
7. Explain the per-dependency scores, OSV advisories, and fixed-version
   suggestions.
8. Demonstrate the report filters and package search.
9. Export the report as CSV.
10. Open Scan History and show that the scan was saved.

`demo_requirements.txt` is clearly marked as demo data and is not the
application's own dependency list. The application's environment dependencies
are in `requirements.txt`.

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Health and database status |
| POST | `/api/upload` | Upload and analyze a requirements file |
| GET | `/api/history` | List saved scans |
| GET | `/api/history/<id>` | Get dependency details for a scan |

## Tests

Deterministic tests cover requirement parsing, route availability, upload
validation, scan saving, unavailable-network handling, and score bands:

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests mock PyPI/OSV and the database write for upload tests, so they do not
depend on internet access or add records to the real scan history.

For a live integration check, use `demo_requirements.txt` from the dashboard.
The actual result depends on current PyPI and OSV data.

## Project structure

```text
app.py                     Flask routes, upload validation, requirements parser
risk_analyser.py           PyPI/OSV integration and risk scoring
database.py                SQLite schema, migrations, scan persistence
templates/index.html       Dashboard and inline upload results
templates/history.html     Saved-scan history
templates/scan_results.html Detailed report
static/css/style.css       Legacy/shared styles
static/img/rmipr-logo.svg  Local DepRisk logo
demo_requirements.txt      Clearly marked demo input
tests/test_app.py          Deterministic unit/integration tests
database/dependency_risk.db Local SQLite database (not committed)
uploads/                   Local uploaded requirements files (not committed)
```

## Limitations

- OSV and PyPI results depend on network availability and current upstream data.
- The update score is a version-distance heuristic, not a runtime compatibility
  test.
- Only exact, non-wildcard `==` pins are treated as installed versions for OSV
  checks.
- The Flask development server is intended for local demonstration, not
  production deployment.
- There is no user authentication; this is a local college project.
- Advisory CVSS vectors are used for severity when available, but the report
  primarily displays OSV severity and fixed-version metadata.
