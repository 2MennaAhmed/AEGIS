import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from scope_guard import require_authorized
from discovery import load_targets

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"
LOG_FILE = REPORTS_DIR / "audit.log"

MODULES = [
    ("DISCOVERY ENGINE", "discovery.py"),
    ("SECURITY AUDITOR", "auditor.py"),
    ("INFORMATION DISCLOSURE", "disclosure.py")
]


def write_log(message):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).isoformat()

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(f"[{timestamp}] {message}\n")


def run_module(name, filename):
    module_path = BASE_DIR / filename

    if not module_path.exists():
        raise FileNotFoundError(f"Module not found: {filename}")

    print(f"\n========== {name} ==========")
    write_log(f"Starting {name}")

    result = subprocess.run(
        [sys.executable, str(module_path)],
        cwd=str(BASE_DIR),
        capture_output=True,
        text=True,
        timeout=300
    )

    if result.stdout:
        print(result.stdout)

    if result.stderr:
        print(result.stderr)

    if result.returncode != 0:
        write_log(f"FAILED: {name}")
        raise RuntimeError(f"{name} failed with exit code {result.returncode}")

    write_log(f"Completed {name}")


def load_json_file(path, default):
    if not path.exists():
        return default

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def show_summary():
    discovery = load_json_file(
        REPORTS_DIR / "discovery_results.json", []
    )

    audit = load_json_file(
        REPORTS_DIR / "security_findings.json", {}
    )

    disclosure = load_json_file(
        REPORTS_DIR / "disclosure_findings.json", {}
    )

    print("\n========== AEGIS ASSESSMENT SUMMARY ==========")
    print(f"Target: {audit.get('target', 'Unknown')}")
    print(f"Services discovered: {len(discovery)}")
    print(f"Security findings: {audit.get('total_findings', 0)}")
    print(f"Information disclosures: {disclosure.get('total_disclosures', 0)}")
    print(f"Experimental score: {audit.get('security_score', 'N/A')}/100")

    print("\nSeverity:")
    for severity, count in audit.get("severity_summary", {}).items():
        print(f"  {severity}: {count}")

    print("\nNOTE:")
    print(
        "The score is experimental and does not certify that "
        "the target is secure."
    )


def main():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    try:
        targets = load_targets()

        if not targets:
            print("[-] No authorized targets configured.")
            return 1

        for target in targets:
            require_authorized(target)

        print("========================================")
        print(" AEGIS AUTOMATED SECURITY ASSESSMENT")
        print("========================================")
        print(f"Authorized targets configured: {len(targets)}")

        write_log("Assessment workflow started.")

        for name, filename in MODULES:
            run_module(name, filename)

        show_summary()

        write_log("Assessment workflow completed successfully.")

        return 0

    except Exception as error:
        message = f"Assessment failed: {error}"
        print(f"\n[-] {message}")
        write_log(message)
        return 1


if __name__ == "__main__":
    sys.exit(main())
