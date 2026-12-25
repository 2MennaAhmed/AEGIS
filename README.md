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

Python 3.10 or newer.
Nmap installed separately on the operating system.
Git.
Python packages listed in requirements.txt.

## Authorized scope
The scope.json file is not included in the repository. Create it manually in the project root directory before running an assessment.
Example:

json
{
  "project_name": "AEGIS Lab",
  "authorized_targets": ["192.0.2.10/32"]
}

Replace the example target with an IP address or network range that you own or are explicitly authorized to assess.
Do not add public or third-party targets without explicit authorization.

## Run on Kali Linux
1. Install the required system packages:

sudo apt update
sudo apt install -y git nmap python3-venv

2. Clone the repository:

git clone https://github.com/2MennaAhmed/AEGIS.git
cd AEGIS

3. Create and activate a virtual environment:

python3 -m venv .venv
source .venv/bin/activate

4. Install Python dependencies:

pip install -r requirements.txt

5. Create your local scope.json file using the example in the Authorized Scope Configuration section.

6. Start the dashboard:

python3 dashboard.py

Open the following address in your browser:

http://127.0.0.1:5000

Stop the server using Ctrl+C.
## Run on Windows

1. Install the following:

Python 3.10 or newer. Make sure Python is added to PATH.
Git.
Nmap for Windows. Make sure nmap.exe is available on PATH.

2. Clone the repository:

Open Command Prompt and run:
git clone https://github.com/2MennaAhmed/AEGIS.git
cd AEGIS

3. Create a virtual environment:

py -m venv .venv

4. Activate the virtual environment:

.venv\Scripts\activate

5. Install Python dependencies:

py -m pip install -r requirements.txt

6. Create your local scope.json file using the example in the Authorized Scope Configuration section.

7. Start the dashboard:

py dashboard.py

Open the following address in your browser:

http://127.0.0.1:5000

The dashboard binds to localhost and is not configured as a public server.

## Dashboard functions

Overview: Displays the latest saved assessment data.

Scope: Displays configured authorized targets.

Findings: Supports search, severity filtering, and port filtering.

History: Opens full reports when a detailed snapshot is available.

Legacy History: Older records without detailed snapshots display summary statistics only. Original findings cannot be reconstructed.

Comparison: Compares summary metrics between two selected records.

Export: Supports JSON and PDF exports for records with full snapshots.

## Important limitations

A filtered port is not proof that a vulnerability exists or that a service is secure.

The displayed security score is an experimental heuristic, not a formal security rating or certification.

The auditor uses predefined rules and does not rely on a comprehensive vulnerability database.

The tool does not perform exploitation.

PDF export requires ReportLab.

Nmap must be installed separately from Python dependencies.

The dashboard is intended for local use.

## Troubleshooting

Dashboard Does Not Start

Make sure the virtual environment is activated, then run:

python3 -m py_compile dashboard.py
pip install -r requirements.txt

On Windows, use:

py -m py_compile dashboard.py
py -m pip install -r requirements.txt

Nmap Cannot Be Found

Verify that Nmap is installed and available on PATH:

nmap --version

Ports Appear as Filtered

Check the lab network configuration and firewall rules. Do not disable the firewall as a troubleshooting shortcut.

## Security Notice

AEGIS is intended exclusively for authorized security assessments. Always verify the configured scope before running an assessment. Never scan systems or networks without explicit permission.
