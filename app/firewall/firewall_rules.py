"""Read-only list of Windows Defender Firewall rules for KOUSER FIREWALL.

This module only READS rules from the Windows registry. It never adds,
changes or deletes any firewall rule.

Each rule is stored by Windows as one text value, for example:

    v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name=...|
"""

import ctypes
import os

try:
    import winreg
except ImportError:  # Not running on Windows
    winreg = None


RULES_KEY = (
    r"SYSTEM\CurrentControlSet\Services\SharedAccess"
    r"\Parameters\FirewallPolicy\FirewallRules"
)

PROTOCOL_NAMES = {
    "1": "ICMPv4",
    "2": "IGMP",
    "6": "TCP",
    "17": "UDP",
    "41": "IPv6",
    "47": "GRE",
    "58": "ICMPv6",
    "256": "Any",
}

ALL_PROFILES = {"Domain", "Private", "Public"}


def _resolve_text(text):
    """Turn Windows resource strings like '@FirewallAPI.dll,-28502'
    into readable text. Returns the original text if that fails."""

    if not text or not text.startswith("@"):
        return text

    try:
        buffer = ctypes.create_unicode_buffer(512)
        result = ctypes.windll.shlwapi.SHLoadIndirectString(
            text, buffer, len(buffer), None
        )

        if result == 0 and buffer.value:
            return buffer.value

    except Exception:
        pass

    return text


def _first(fields, key, default=""):

    values = fields.get(key)
    return values[0] if values else default


def _join_ports(fields, prefix):
    """Join every LPort* / RPort* value into one readable string."""

    ports = []

    for key, values in fields.items():
        if key.startswith(prefix):
            ports.extend(values)

    return ", ".join(ports) if ports else "Any"


def parse_rule(rule_id, raw):
    """Convert one raw registry rule string into a dictionary."""

    fields = {}

    for part in raw.split("|")[1:]:

        if "=" not in part:
            continue

        key, value = part.split("=", 1)
        fields.setdefault(key, []).append(value)

    # Name
    name = _resolve_text(_first(fields, "Name")) or rule_id

    # Direction
    direction = (
        "Inbound" if _first(fields, "Dir").lower() == "in"
        else "Outbound"
    )

    # Action
    action_raw = _first(fields, "Action")

    if action_raw.lower() == "allow":
        action = "Allow"
    elif action_raw.lower() == "block":
        action = "Block"
    else:
        action = action_raw or "Unknown"

    # Enabled
    enabled = _first(fields, "Active").upper() == "TRUE"

    # Protocol
    protocol_number = _first(fields, "Protocol")
    protocol = (
        PROTOCOL_NAMES.get(protocol_number, protocol_number)
        if protocol_number else "Any"
    )

    # Ports
    local_ports = _join_ports(fields, "LPort")
    remote_ports = _join_ports(fields, "RPort")

    # Program
    if _first(fields, "App"):
        program = os.path.expandvars(_first(fields, "App"))
    elif _first(fields, "Svc"):
        program = "Service: " + _first(fields, "Svc")
    elif _first(fields, "AppPkgId"):
        program = "Microsoft Store app"
    else:
        program = "Any"

    # Profiles
    profile_set = set(fields.get("Profile", []))

    if not profile_set or profile_set >= ALL_PROFILES:
        profiles = "All"
    else:
        profiles = ", ".join(sorted(profile_set))

    return {
        "id": rule_id,
        "name": name,
        "direction": direction,
        "action": action,
        "enabled": enabled,
        "protocol": protocol,
        "local_ports": local_ports,
        "remote_ports": remote_ports,
        "program": program,
        "profiles": profiles,
        "search_text": " ".join([
            name, program, protocol, local_ports, remote_ports,
        ]).lower(),
    }


def load_firewall_rules():
    """Return (rules, error_message). error_message is '' on success."""

    if winreg is None:
        return [], "Windows registry is not available on this system."

    rules = []

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RULES_KEY) as key:

            index = 0

            while True:

                try:
                    rule_id, value, _ = winreg.EnumValue(key, index)
                except OSError:
                    break

                index += 1

                if isinstance(value, str):
                    rules.append(parse_rule(rule_id, value))

    except OSError as error:
        return [], f"Could not read Windows Firewall rules: {error}"

    rules.sort(key=lambda rule: rule["name"].lower())

    return rules, ""


if __name__ == "__main__":

    rules, error = load_firewall_rules()

    print("\n========== KOUSER FIREWALL ==========")
    print("     WINDOWS FIREWALL RULES (read-only)")
    print("=====================================\n")

    if error:
        print("Error:", error)

    print("Total rules:", len(rules))
    print("Enabled    :", sum(1 for r in rules if r["enabled"]))
    print("Block rules:", sum(1 for r in rules if r["action"] == "Block"))
    print()

    for rule in rules[:10]:
        print(
            f"{rule['name'][:45]:<45} | {rule['direction']:<8} | "
            f"{rule['action']:<5} | "
            f"{'Enabled' if rule['enabled'] else 'Disabled'}"
        )