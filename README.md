# AEGIS - Automated Security Assessment Platform

AEGIS is a local web dashboard and authorized security assessment tool. It is intended for systems and lab targets for which the operator has explicit permission to perform assessment.

## Features

Authorized target scope validation using scope.json.
Nmap service discovery for configured targets.
Rule-based security observations.
Basic HTTP security-header and service-banner disclosure checks.
Local Flask dashboard.
Assessment history and detailed report snapshots.
Search and severity/port filters.
Comparison of two history records.
JSON and optional PDF report export.

## Architecture

scope_guard.py: validates target IPs against the authorized scope.
discovery.py: discovers selected TCP services using Nmap.
auditor.py: creates rule-based findings from discovery output.
disclosure.py: inspects selected open services for basic disclosures.
main.py: runs the assessment pipeline.
dashboard.py: Flask UI, APIs, history, and report exports.
templates/index.html: dashboard interface.
static/style.css: dashboard styling.
reports/: generated assessment results and history.

report.py is currently a reserved placeholder; report export is implemented inside dashboard.py.

## Requirements

Python 3.10 or newer recommended.
Nmap installed separately on the operating system.
Python packages listed in requirements.txt.

## Authorized scope
Create a scope.json file in the project folder before running AEGIS. Include only targets you own or are explicitly authorized to test.

Example:

json
{
  "project_name": "AEGIS Lab",
  "authorized_targets": ["192.0.2.10/32"]
}

## Run on Kali Linux
Install Nmap if it is not already installed:

bash
sudo apt update
sudo apt install -y nmap python3-venv

Clone the project and start the dashboard:

bash
git clone https://github.com/2MennaAhmed/AEGIS.git
cd AEGIS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 dashboard.py

Create scope.json (see above) before running an assessment.

Open http://127.0.0.1:5000. Stop the web server with Ctrl+C.

Do not add public or third-party targets without explicit authorization.
## Run on Windows

1. Install Python 3 and select the option to add Python to PATH.
2. Install Git.
3. Install Nmap for Windows and ensure nmap.exe is available on PATH.
4. Open Command Prompt and run:
bat
git clone https://github.com/2MennaAhmed/AEGIS.git
cd AEGIS
py -m pip install -r requirements.txt
py dashboard.py

Create scope.json (see above) before running an assessment.

Open http://127.0.0.1:5000.

The web dashboard binds to localhost. It is not configured as a public server.

## Dashboard functions

- Overview: latest saved report data.
- Scope: displays configured authorized targets.
- Findings: search, severity filter, and port filter.
- History: open full reports where a snapshot exists.
- Legacy history: older records without a saved detail snapshot can only display summary statistics; original findings cannot be reconstructed.
- Comparison: compares summary metrics for two selected records.
- Export: JSON and PDF exports are available for records with full snapshots.

## Important limitations

- A filtered port is not proof of a vulnerability and is not proof that a service is secure.
- The displayed security score is a simple experimental heuristic, not a formal security rating or certification.
- The auditor uses rules, not a comprehensive vulnerability database.
- The tool does not perform exploitation.
- PDF export requires ReportLab.
- Nmap must be installed separately from Python dependencies.
- The dashboard is intended for local use.

## Troubleshooting

If the dashboard cannot start (with the virtual environment activated on Kali):

bash
python3 -m py_compile dashboard.py
pip install -r requirements.txt

If Nmap cannot be found, verify:

bash
nmap --version

If port results are filtered, check lab networking and firewall rules. Do not disable the firewall as a troubleshooting shortcut.

The ZIP archive includes the project source, documentation, and existing
reports, while excluding Python cache folders and backup c
