import json
import ipaddress
from pathlib import Path

import nmap

from scope_guard import (
    require_authorized,
    get_authorized_targets
)

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"
CONFIG_FILE = REPORTS_DIR / "scan_config.json"
OUTPUT_FILE = REPORTS_DIR / "discovery_results.json"

DEFAULT_PORTS = [21, 22, 80, 443, 445, 3306, 8080]

SCAN_PROFILES = {
    "service": "-n -Pn -sV -T3",
    "connect": "-n -Pn -sT -T3"
}


def validate_ports(ports):
    if not isinstance(ports, list) or not ports:
        raise ValueError("At least one port must be selected.")

    if len(ports) > 50:
        raise ValueError("A maximum of 50 ports is allowed.")

    validated = []

    for port in ports:
        if isinstance(port, bool):
            raise ValueError("Invalid port value.")

        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid port: {port}")

        if not 1 <= port <= 65535:
            raise ValueError(f"Port out of range: {port}")

        if port not in validated:
            validated.append(port)

    return validated


def load_scan_config():
    default_config = {
        "target": None,
        "ports": DEFAULT_PORTS,
        "profile": "service"
    }

    if not CONFIG_FILE.exists():
        return default_config

    with open(CONFIG_FILE, "r", encoding="utf-8") as file:
        config = json.load(file)

    target = config.get("target")

    if target:
        try:
            ipaddress.ip_address(target)
        except ValueError:
            raise ValueError("Invalid scan target IP.")

        require_authorized(target)

    ports = validate_ports(config.get("ports", DEFAULT_PORTS))
    profile = config.get("profile", "service")

    if profile not in SCAN_PROFILES:
        raise ValueError("Unsupported scan profile.")

    return {
        "target": target,
        "ports": ports,
        "profile": profile
    }


def load_targets():
    config = load_scan_config()

    if config["target"]:
        require_authorized(config["target"])
        return [config["target"]]

    return get_authorized_targets()


def discover_target(target, ports=None, profile=None):
    require_authorized(target)

    if ports is None or profile is None:
        config = load_scan_config()
        ports = config["ports"]
        profile = config["profile"]

    ports = validate_ports(ports)

    if profile not in SCAN_PROFILES:
        raise ValueError("Unsupported scan profile.")

    port_argument = ",".join(str(port) for port in ports)
    arguments = f"{SCAN_PROFILES[profile]} -p {port_argument}"

    print(f"\n[+] Authorized target: {target}")
    print(f"[+] Profile: {profile}")
    print(f"[+] Ports: {port_argument}")

    scanner = nmap.PortScanner()
    scanner.scan(
        hosts=target,
        arguments=arguments,
        timeout=300
    )

    results = []

    for host in scanner.all_hosts():
        require_authorized(host)

        for protocol in scanner[host].all_protocols():
            for port, details in scanner[host][protocol].items():
                results.append({
                    "host": host,
                    "protocol": protocol,
                    "port": int(port),
                    "state": details.get("state", "unknown"),
                    "service": details.get("name", "unknown"),
                    "product": details.get("product", ""),
                    "version": details.get("version", ""),
                    "extrainfo": details.get("extrainfo", ""),
                    "method": profile
                })

    return results


def main():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    config = load_scan_config()
    targets = load_targets()

    if not targets:
        print("[-] No authorized targets available.")
        return

    all_results = []

    for target in targets:
        require_authorized(target)

        try:
            results = discover_target(
                target,
                config["ports"],
                config["profile"]
            )
            all_results.extend(results)

        except Exception as error:
            print(f"[-] Scan failed for {target}: {error}")

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(all_results, file, indent=4)

    print("\n========== DISCOVERY SUMMARY ==========")
    print(f"Targets configured: {len(targets)}")
    print(f"Services discovered: {len(all_results)}")
    print(f"Results saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
