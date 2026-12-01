"""Read-only Windows Defender Firewall status for KOUSER FIREWALL.

This module only READS settings. It never changes, adds or removes
any firewall rule or setting.

It reads the "EnableFirewall" value for each Windows Firewall profile
from the registry (no Administrator rights needed) and checks whether
the Windows Firewall service (MpsSvc) is running.
"""

import psutil

try:
    import winreg
except ImportError:  # Not running on Windows
    winreg = None


FIREWALL_POLICY_KEY = (
    r"SYSTEM\CurrentControlSet\Services\SharedAccess"
    r"\Parameters\FirewallPolicy"
)

# Friendly name -> registry sub-key
PROFILE_KEYS = {
    "Domain": "DomainProfile",
    "Private": "StandardProfile",
    "Public": "PublicProfile",
}


def _read_profile_enabled(sub_key):
    """Return True/False for a profile, or None if it can't be read."""

    if winreg is None:
        return None

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            FIREWALL_POLICY_KEY + "\\" + sub_key,
        ) as key:
            value, _ = winreg.QueryValueEx(key, "EnableFirewall")
            return bool(value)

    except OSError:
        return None


def _is_service_running():
    """Return True/False for the Windows Firewall service, or None."""

    try:
        service = psutil.win_service_get("MpsSvc")
        return service.status() == "running"

    except Exception:
        return None


def get_firewall_status():
    """Return the current Windows Firewall state (read-only)."""

    return {
        "profiles": {
            name: _read_profile_enabled(sub_key)
            for name, sub_key in PROFILE_KEYS.items()
        },
        "service_running": _is_service_running(),
    }


def summarize_firewall_status(status):
    """Turn raw status into (headline, description, level).

    level is "ok", "warning" or "danger" so the GUI can pick a colour.
    """

    profiles = status.get("profiles", {})
    service_running = status.get("service_running")

    known = {
        name: value
        for name, value in profiles.items()
        if value is not None
    }

    if not known:
        return (
            "Unknown",
            "Could not read Windows Firewall settings",
            "warning",
        )

    if service_running is False:
        return (
            "Stopped",
            "Windows Firewall service is not running",
            "danger",
        )

    on_profiles = [name for name, value in known.items() if value]
    off_profiles = [name for name, value in known.items() if not value]

    if not off_profiles:
        if len(on_profiles) == len(PROFILE_KEYS):
            return (
                "Enabled",
                "Windows Firewall is ON for all profiles",
                "ok",
            )
        return (
            "Enabled",
            "ON: " + ", ".join(on_profiles),
            "ok",
        )

    if not on_profiles:
        return (
            "Disabled",
            "Windows Firewall is OFF for all profiles",
            "danger",
        )

    return (
        "Partial",
        "ON: " + ", ".join(on_profiles)
        + "  |  OFF: " + ", ".join(off_profiles),
        "warning",
    )


if __name__ == "__main__":

    status = get_firewall_status()

    print("\n========== KOUSER FIREWALL ==========")
    print("     WINDOWS FIREWALL STATUS (read-only)")
    print("=====================================\n")

    for name, value in status["profiles"].items():
        if value is None:
            text = "Unknown"
        else:
            text = "ON" if value else "OFF"
        print(f"{name:<8}: {text}")

    print("Service :", status["service_running"])

    headline, description, level = summarize_firewall_status(status)

    print(f"\nSummary : {headline} - {description} ({level})")
