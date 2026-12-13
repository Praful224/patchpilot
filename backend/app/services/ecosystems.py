EcosystemEntry = dict[str, object]

ECOSYSTEM_CATALOG: list[EcosystemEntry] = [
    # Linux (Current + Enterprise LTS / Legacy)
    {"id": "Ubuntu:24.04", "label": "Ubuntu 24.04 LTS (Noble)", "category": "linux", "os_family": "ubuntu", "package_manager": "apt / dpkg"},
    {"id": "Ubuntu:22.04", "label": "Ubuntu 22.04 LTS (Jammy)", "category": "linux", "os_family": "ubuntu", "package_manager": "apt / dpkg"},
    {"id": "Ubuntu:20.04", "label": "Ubuntu 20.04 LTS (Focal)", "category": "linux", "os_family": "ubuntu", "package_manager": "apt / dpkg"},
    {"id": "Debian:12", "label": "Debian 12 (Bookworm)", "category": "linux", "os_family": "debian", "package_manager": "apt / dpkg"},
    {"id": "Debian:11", "label": "Debian 11 (Bullseye)", "category": "linux", "os_family": "debian", "package_manager": "apt / dpkg"},
    {"id": "RedHat:9", "label": "Red Hat Enterprise Linux 9", "category": "linux", "os_family": "rhel", "package_manager": "dnf / rpm"},
    {"id": "RedHat:8", "label": "Red Hat Enterprise Linux 8", "category": "linux", "os_family": "rhel", "package_manager": "dnf / rpm"},
    {"id": "Alpine:3.20", "label": "Alpine Linux 3.20", "category": "linux", "os_family": "alpine", "package_manager": "apk"},
    {"id": "Alpine:3.19", "label": "Alpine Linux 3.19", "category": "linux", "os_family": "alpine", "package_manager": "apk"},
    # Windows (Modern + Legacy Server/Desktop)
    {"id": "Windows:11", "label": "Windows 11", "category": "windows", "os_family": "windows", "package_manager": "winget / PowerShell"},
    {"id": "Windows:10", "label": "Windows 10 (Enterprise/LTSC)", "category": "windows", "os_family": "windows", "package_manager": "winget / PowerShell"},
    {"id": "WindowsServer:2022", "label": "Windows Server 2022", "category": "windows", "os_family": "windows", "package_manager": "winget / PowerShell"},
    {"id": "WindowsServer:2019", "label": "Windows Server 2019", "category": "windows", "os_family": "windows", "package_manager": "winget / PowerShell"},
    {"id": "WindowsServer:2016", "label": "Windows Server 2016", "category": "windows", "os_family": "windows", "package_manager": "PowerShell / WUA"},
    # macOS (Modern + Older Supported)
    {"id": "macOS:15", "label": "macOS 15 Sequoia", "category": "macos", "os_family": "macos", "package_manager": "softwareupdate / brew"},
    {"id": "macOS:14", "label": "macOS 14 Sonoma", "category": "macos", "os_family": "macos", "package_manager": "softwareupdate / brew"},
    {"id": "macOS:13", "label": "macOS 13 Ventura", "category": "macos", "os_family": "macos", "package_manager": "softwareupdate / brew"},
    {"id": "Homebrew", "label": "Homebrew (macOS / Linux)", "category": "macos", "os_family": "macos", "package_manager": "brew"},
    # Package Registries & Non-OS Vendors
    {"id": "PyPI", "label": "PyPI (Python)", "category": "package_registry", "os_family": None, "package_manager": "pip / uv"},
    {"id": "npm", "label": "npm (Node.js)", "category": "package_registry", "os_family": None, "package_manager": "npm / pnpm"},
    {"id": "Go", "label": "Go Modules", "category": "package_registry", "os_family": None, "package_manager": "go"},
    {"id": "Network:Appliance", "label": "Network & Firewall Appliances", "category": "package_registry", "os_family": None, "package_manager": "vendor firmware"},
    {"id": "Vendor:Application", "label": "Third-Party Apps & Firmware", "category": "package_registry", "os_family": None, "package_manager": "vendor patch"},
]


def get_ecosystem_catalog_with_counts(counts: dict[str, int]) -> list[dict]:
    known_ids = {item["id"] for item in ECOSYSTEM_CATALOG}
    result = [
        {**item, "cve_count": counts.get(str(item["id"]), 0)}
        for item in ECOSYSTEM_CATALOG
    ]
    for eco_id, count in sorted(counts.items()):
        if eco_id not in known_ids:
            result.append(
                {
                    "id": eco_id,
                    "label": eco_id,
                    "category": "package_registry",
                    "os_family": None,
                    "package_manager": "osv",
                    "cve_count": count,
                }
            )
    return result
