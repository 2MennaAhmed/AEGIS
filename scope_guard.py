import ipaddress
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SCOPE_FILE = BASE_DIR / "scope.json"


def load_scope():
    if not SCOPE_FILE.exists():
        raise FileNotFoundError("scope.json was not found.")

    with open(SCOPE_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    networks = []

    for entry in data.get("authorized_targets", []):
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as error:
            raise ValueError(f"Invalid authorized network: {entry}") from error

    if not networks:
        raise ValueError("No authorized targets configured.")

    return networks


def is_authorized(target):
    try:
        address = ipaddress.ip_address(str(target).strip())
    except ValueError:
        return False

    return any(address in network for network in load_scope())


def require_authorized(target):
    if not is_authorized(target):
        raise PermissionError(
            f"Target {target} is outside the authorized scope."
        )
    return True


def validate_discovered_ips(ips):
    authorized = []
    blocked = []

    for target in ips:
        if is_authorized(target):
            authorized.append(target)
        else:
            blocked.append(target)

    return authorized, blocked


def get_authorized_targets(max_targets=256):
    targets = []

    for network in load_scope():
        if network.num_addresses > max_targets:
            raise ValueError(
                f"Network {network} is too large to expand safely."
            )

        for address in network.hosts():
            targets.append(str(address))

            if len(targets) > max_targets:
                raise ValueError("Authorized target limit exceeded.")

    return sorted(set(targets))
