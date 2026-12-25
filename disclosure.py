import json
import socket
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

from scope_guard import require_authorized

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"

DISCOVERY_FILE = REPORTS_DIR / "discovery_results.json"
OUTPUT_FILE = REPORTS_DIR / "disclosure_findings.json"

TIMEOUT = 5

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "Missing Content Security Policy",
        "MEDIUM",
        "A Content Security Policy header was not observed.",
        "The browser may have fewer restrictions against certain "
        "content-injection attacks.",
        "Define a suitable Content-Security-Policy for the application."
    ),
    "X-Frame-Options": (
        "Missing X-Frame-Options",
        "LOW",
        "The X-Frame-Options header was not observed.",
        "The application may be more exposed to clickjacking if framing "
        "is not restricted by another policy.",
        "Set X-Frame-Options or an appropriate frame-ancestors CSP directive."
    ),
    "X-Content-Type-Options": (
        "Missing X-Content-Type-Options",
        "LOW",
        "The X-Content-Type-Options header was not observed.",
        "Browsers may perform MIME type sniffing in some situations.",
        "Set X-Content-Type-Options: nosniff."
    ),
    "Referrer-Policy": (
        "Missing Referrer-Policy",
        "INFO",
        "The Referrer-Policy header was not observed.",
        "Referrer information may be disclosed according to browser defaults.",
        "Set an appropriate Referrer-Policy."
    )
}


def load_discovery():
    if not DISCOVERY_FILE.exists():
        raise FileNotFoundError("Discovery results not found.")

    with open(DISCOVERY_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise ValueError("Invalid discovery results format.")

    return data


def create_finding(item, title, severity, details, impact,
                   recommendation, evidence):
    return {
        "host": item.get("host"),
        "port": item.get("port"),
        "service": item.get("service"),
        "title": title,
        "severity": severity,
        "details": details,
        "description": details,
        "impact": impact,
        "evidence": evidence,
        "recommendation": recommendation,
        "status": "open"
    }


def check_http(item):
    host = item.get("host")
    port = int(item.get("port"))
    service = str(item.get("service", "")).lower()

    require_authorized(host)

    scheme = "https" if service == "https" else "http"
    url = f"{scheme}://{host}:{port}/"

    findings = []

    request = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": "AEGIS-Security-Assessment/2.0"}
    )

    headers = {}
    server = ""
    powered_by = ""

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            headers = dict(response.headers.items())
            server = response.headers.get("Server", "")
            powered_by = response.headers.get("X-Powered-By", "")

    except urllib.error.HTTPError as error:
        headers = dict(error.headers.items()) if error.headers else {}
        server = headers.get("Server", "")
        powered_by = headers.get("X-Powered-By", "")

    except Exception as error:
        findings.append(
            create_finding(
                item,
                "HTTP inspection unsuccessful",
                "INFO",
                "The HTTP inspection request could not be completed.",
                "HTTP security headers could not be evaluated.",
                "Verify that the service is reachable and supports HTTP "
                "HEAD requests.",
                {"error": str(error)}
            )
        )
        return findings

    if server:
        findings.append(
            create_finding(
                item,
                "Server banner disclosed",
                "INFO",
                "The HTTP response exposed a Server header.",
                "Server information can help an observer identify the "
                "software environment.",
                "Consider minimizing unnecessary server banner information.",
                {"Server": server}
            )
        )

    if powered_by:
        findings.append(
            create_finding(
                item,
                "Technology information disclosed",
                "INFO",
                "The HTTP response exposed an X-Powered-By header.",
                "Technology details may help an observer profile the "
                "application stack.",
                "Remove unnecessary X-Powered-By information.",
                {"X-Powered-By": powered_by}
            )
        )

    for header, rule in SECURITY_HEADERS.items():
        if header not in headers:
            title, severity, details, impact, recommendation = rule

            findings.append(
                create_finding(
                    item,
                    title,
                    severity,
                    details,
                    impact,
                    recommendation,
                    {
                        "checked_header": header,
                        "observed": False
                    }
                )
            )

    return findings


def check_banner(item):
    host = item.get("host")
    port = int(item.get("port"))

    require_authorized(host)

    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            sock.settimeout(TIMEOUT)

            try:
                data = sock.recv(1024)
            except socket.timeout:
                data = b""

        if not data:
            return []

        banner = data.decode("utf-8", errors="replace").strip()

        if not banner:
            return []

        return [
            create_finding(
                item,
                "Service banner disclosed",
                "INFO",
                "The service returned a readable banner.",
                "Banner details may assist service identification and "
                "environment profiling.",
                "Disable unnecessary banner information where supported.",
                {"banner": banner[:500]}
            )
        ]

    except Exception as error:
        return [
            create_finding(
                item,
                "Banner inspection unsuccessful",
                "INFO",
                "A service banner could not be collected.",
                "The service identification remains incomplete.",
                "Review service reachability and repeat the inspection "
                "if required.",
                {"error": str(error)}
            )
        ]


def main():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    services = load_discovery()
    findings = []
    inspected = 0
    targets = set()

    for item in services:
        if str(item.get("state", "")).lower() != "open":
            continue

        host = item.get("host")
        service = str(item.get("service", "")).lower()

        if not host:
            continue

        try:
            require_authorized(host)

            port = int(item.get("port"))

            if not 1 <= port <= 65535:
                continue

            if service in ("http", "https", "http-proxy"):
                inspected += 1
                findings.extend(check_http(item))

            elif service in ("ftp", "ssh"):
                inspected += 1
                findings.extend(check_banner(item))

            targets.add(host)

        except Exception as error:
            print(f"[-] Inspection skipped: {error}")

    result = {
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "target": ", ".join(sorted(targets)) if targets else "unknown",
        "services_inspected": inspected,
        "total_disclosures": len(findings),
        "findings": findings
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    print("========== DISCLOSURE SUMMARY ==========")
    print(f"Services inspected: {inspected}")
    print(f"Disclosures collected: {len(findings)}")
    print(f"Results saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
