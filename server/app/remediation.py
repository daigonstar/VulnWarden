"""Plain-language fix steps for an affected package.

Debian and Ubuntu track *source* packages, which can build several binary
packages with different names, so their steps say so. Exact per-device
steps arrive with the agent (step 3), which knows what is installed.
"""


def fix_step(ecosystem: str, package: str, fixed: str | None, status: str,
             advisory: str | None = None) -> str:
    distro, _, release = ecosystem.partition(":")
    where = f" ({release})" if release else ""
    if status == "wontfix":
        return (f"{distro.capitalize()}{where} will not fix {package}. Consider removing it, "
                "restricting access to it, or another mitigation.")
    if status != "fixed" or not fixed:
        return (f"No fixed {package} package for {distro.capitalize()}{where} yet. "
                "Watch for an update and apply any published mitigation.")
    if distro == "arch":
        return f"Upgrade {package} to {fixed} or later: sudo pacman -Syu"
    if distro in ("debian", "ubuntu"):
        return (f"Upgrade packages built from the {package} source package to {fixed} or later: "
                "sudo apt update && sudo apt upgrade")
    if distro == "alpine":
        return f"Upgrade {package} to {fixed} or later: apk update && apk upgrade {package}"
    if distro in ("redhat", "rockylinux", "almalinux"):
        if advisory and distro == "redhat":
            return f"Apply {advisory} ({package} {fixed} or later): sudo dnf upgrade --advisory={advisory}"
        return f"Upgrade {package} to {fixed} or later: sudo dnf upgrade {package}"
    return f"Upgrade {package} to {fixed} or later."
