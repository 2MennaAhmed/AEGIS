import json
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"

DISCOVERY_FILE = REPORTS_DIR / "discovery_results.json"
OUTPUT_FILE = REPORTS_DIR / "security_findings.json"


def load_discovery():
    if not DISCOVERY_FILE.exists():
        raise FileNotFoundError("Discovery results not found.")

    with open(DISCOVERY_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise ValueError("Invalid discovery results format.")

    return data


def create_finding(
    item,
    title,
    severity,
    description,
    impact,
    recommendation,
    finding_type="observation",
    confidence="Medium",
    evidence=None
):
    evidence = evidence or {}

    return {
        "host": item.get("host", "unknown"),
        "port": item.get("port"),
        "protocol": item.get("protocol", "tcp"),
        "service": item.get("service", "unknown"),
        "title": title,
        "severity": severity,
        "type": finding_type,
        "description": description,
        "evidence": evidence,
        "impact": impact,
        "confidence": confidence,
        "recommendation": recommendation,
        "status": "open"
    }


def analyze_service(item):
    state = str(item.get("state", "unknown")).lower()
    service = str(item.get("service", "unknown")).lower()

    evidence = {
        "observed_state": state,
        "service": item.get("service", "unknown"),
        "product": item.get("product", ""),
        "version": item.get("version", ""),
        "port": item.get("port"),
        "protocol": item.get("protocol", "tcp")
    }

    if state == "filtered":
        return create_finding(
            item,
            "Port traffic is filtered",
            "INFO",
            "Network filtering prevented confirmation of the service state.",
            "The service state remains unknown. This result does not confirm "
            "that a vulnerability exists.",
            "Review firewall and network filtering rules if service "
            "availability needs to be verified.",
            finding_type="observation",
            confidence="High",
            evidence=evidence
        )

    if state != "open":
        return create_finding(
            item,
            f"Port state: {state}",
            "INFO",
            "The port was not reported as open during discovery.",
            "No exposed service was confirmed on this port in the collected "
            "scan result.",
            "Investigate further only if this service is expected to be "
            "available.",
            finding_type="observation",
            confidence="High",
            evidence=evidence
        )

    service_rules = {
        "ftp": (
            "FTP service exposed",
            "MEDIUM",
            "An FTP service was reported as open. Traditional FTP may transmit "
            "credentials and data without encryption.",
            "If unencrypted FTP is used, credentials and transferred data "
            "could be exposed to network interception.",
            "Prefer SFTP or FTPS. Disable anonymous access when unnecessary "
            "and restrict access to trusted networks."
        ),
        "ssh": (
            "SSH service exposed",
            "LOW",
            "An SSH service was reported as open.",
            "An exposed remote administration service increases the "
            "accessible attack surface.",
            "Restrict SSH access, use key-based authentication, disable "
            "unneeded accounts and apply security updates."
        ),
        "http": (
            "HTTP service exposed",
            "LOW",
            "An HTTP service was reported as open.",
            "If sensitive information is transmitted without encryption, "
            "it may be exposed to network interception.",
            "Use HTTPS for sensitive traffic and review the web server "
            "configuration."
        ),
        "https": (
            "HTTPS service exposed",
            "INFO",
            "An HTTPS service was reported as open.",
            "The service is reachable. This result alone does not establish "
            "whether its TLS configuration is secure.",
            "Review TLS versions, certificate validity and security headers."
        ),
        "microsoft-ds": (
            "SMB service exposed",
            "MEDIUM",
            "An SMB service was reported as open.",
            "An exposed file-sharing service may increase the risk of "
            "unauthorized access if access controls are weak.",
            "Restrict SMB to trusted networks, enforce authentication and "
            "apply security updates."
        ),
        "mysql": (
            "Database service exposed",
            "MEDIUM",
            "A MySQL service was reported as open.",
            "An accessible database service may expose sensitive data if "
            "authentication or network restrictions are weak.",
            "Restrict database access to trusted hosts and enforce strong "
            "authentication."
        )
    }

    rule = service_rules.get(service)

    if rule:
        title, severity, description, impact, recommendation = rule
    else:
        title = f"Exposed service: {service}"
        severity = "INFO"
        description = (
            f"The service {service} was reported as open. "
            "Its security configuration has not been verified."
        )
        impact = (
            "An exposed service increases the reachable attack surface. "
            "Actual risk depends on its configuration and access controls."
        )
        recommendation = (
            "Confirm that the service is required, restrict access and "
            "keep its software updated."
        )

    return create_finding(
        item,
        title,
        severity,
        description,
        impact,
        recommendation,
        finding_type="exposure",
        confidence="Medium",
        evidence=evidence
    )


def calculate_score(findings):
    deductions = {
        "HIGH": 20,
        "MEDIUM": 10,
        "LOW": 5,
        "INFO": 0
    }

    score = 100

    for finding in findings:
        score -= deductions.get(finding["severity"], 0)

    return max(0, score)


def main():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    services = load_discovery()
    findings = [analyze_service(item) for item in services]

    severity_summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for finding in findings:
        severity = finding["severity"]

        if severity in severity_summary:
            severity_summary[severity] += 1

    targets = sorted({
        item.get("host", "unknown")
        for item in services
    })

    score = calculate_score(findings)

    result = {
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "target": ", ".join(targets) if targets else "unknown",
        "total_services": len(services),
        "total_findings": len(findings),
        "security_score": score,
        "score_type": "experimental_heuristic",
        "score_interpretation": (
            "Experimental heuristic only. This score is not a security "
            "certification and does not prove that the target is secure."
        ),
        "severity_summary": severity_summary,
        "findings": findings
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    print("========== SECURITY AUDIT SUMMARY ==========")
    print(f"Services analyzed: {len(services)}")
    print(f"Findings generated: {len(findings)}")
    print(f"Experimental score: {score}/100")
    print("Severity summary:", severity_summary)
    print(f"Results saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
