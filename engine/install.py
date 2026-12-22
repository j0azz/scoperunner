#!/usr/bin/env python3
"""Install the BountyFlow engine on Kali or another Debian-based Linux system."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
ENGINE_REQUIREMENTS = PROJECT_ROOT / "requirements.txt"
ACTIVE_VENV = sys.prefix != sys.base_prefix
VENV_PATH = (
    Path(sys.prefix)
    if ACTIVE_VENV
    else Path.home() / ".local" / "share" / "bountyflow" / "venv"
)
SYSTEM_PACKAGES = {
    "tmux": ("tmux",),
    "chromium": ("chromium", "chromium-browser", "google-chrome"),
    "chromium-driver": ("chromedriver",),
    "curl": ("curl",),
    "git": ("git",),
    "golang-go": ("go",),
    "amass": ("amass",),
    "theharvester": ("theHarvester", "theharvester"),
    "whois": ("whois",),
    "dnsutils": ("dig",),
    "dnsrecon": ("dnsrecon",),
    "nmap": ("nmap",),
    "whatweb": ("whatweb",),
    "wafw00f": ("wafw00f",),
    "testssl.sh": ("testssl.sh", "testssl"),
    "nikto": ("nikto",),
    "dirb": ("dirb",),
}
GO_TOOLS = (
    ("subfinder", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ("httpx", "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ("dnsx", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    ("nuclei", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ("katana", "github.com/projectdiscovery/katana/cmd/katana@latest"),
    ("ffuf", "github.com/ffuf/ffuf/v2@latest"),
)
WORDLIST_CANDIDATES = (
    Path("/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"),
    Path("/usr/share/wordlists/dirb/common.txt"),
    Path("/usr/share/dirb/wordlists/common.txt"),
)
TOOL_PACKAGES = {
    "tmux": "tmux",
    "chromium": "chromium",
    "chromium-browser": "chromium",
    "chromedriver": "chromium-driver",
    "curl": "curl",
    "git": "git",
    "go": "golang-go",
    "amass": "amass",
    "theharvester": "theharvester",
    "whois": "whois",
    "dig": "dnsutils",
    "dnsrecon": "dnsrecon",
    "nmap": "nmap",
    "whatweb": "whatweb",
    "wafw00f": "wafw00f",
    "testssl": "testssl.sh",
    "testssl.sh": "testssl.sh",
    "nikto": "nikto",
    "dirb": "dirb",
}
GO_TOOL_MODULES = dict(GO_TOOLS)
TOOL_ALIASES = {
    "theharvester": "theharvester",
    "theHarvester".lower(): "theharvester",
    "chromium-browser": "chromium",
}


def run(command: list[str], *, cwd: Path | None = None,
        env: dict[str, str] | None = None) -> None:
    print("+", " ".join(str(part) for part in command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def is_debian_based() -> bool:
    try:
        values = {}
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator:
                values[key] = value.strip('"').lower()
    except OSError:
        return False
    identifiers = {values.get("ID", "")}
    identifiers.update(values.get("ID_LIKE", "").split())
    return bool(identifiers.intersection({"kali", "debian", "ubuntu"}))


def missing_system_requirements() -> list[str]:
    missing = []
    if not ACTIVE_VENV:
        with tempfile.TemporaryDirectory(prefix="bountyflow-venv-check-") as directory:
            probe_env = Path(directory) / "venv"
            venv_result = subprocess.run(
                [sys.executable, "-m", "venv", str(probe_env)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        if venv_result.returncode != 0:
            missing.append("python3-venv")
    for package, binaries in SYSTEM_PACKAGES.items():
        if not any(shutil.which(binary) for binary in binaries):
            missing.append(package)
    return missing


def install_system_requirements(packages: list[str], skip_apt: bool) -> None:
    if not packages:
        print("System requirements already installed.")
        return
    if skip_apt:
        raise SystemExit(
            "Missing system packages: " + ", ".join(packages)
            + ". Re-run without --skip-apt."
        )

    apt = shutil.which("apt-get")
    if apt is None:
        raise SystemExit("apt-get is required to install Kali system dependencies.")
    if os.geteuid() == 0:
        privilege_prefix = []
    else:
        sudo = shutil.which("sudo")
        if sudo is None:
            raise SystemExit("sudo is required to install system packages.")
        privilege_prefix = [sudo]
    run(privilege_prefix + [apt, "update"])
    run(privilege_prefix + [apt, "install", "-y", *packages])


def install_go_tools(update: bool = False) -> Path:
    go = shutil.which("go")
    if go is None:
        raise SystemExit("Go is required to install the stage scanner tools.")
    binary_dir = VENV_PATH / "bin"
    binary_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GOBIN"] = str(binary_dir)
    env["PATH"] = str(binary_dir) + os.pathsep + env.get("PATH", "")

    for name, module in GO_TOOLS:
        destination = binary_dir / name
        if destination.is_file() and not update:
            print(f"{name} already installed in {binary_dir}")
            continue
        run([go, "install", module], env=env)
        if not destination.is_file():
            raise SystemExit(
                f"go install completed but did not create {destination}"
            )
    return binary_dir


def install_one_go_tool(name: str, update: bool = False) -> Path:
    go = shutil.which("go")
    if go is None:
        raise SystemExit("Go is required to install the stage scanner tools.")
    binary_dir = VENV_PATH / "bin"
    binary_dir.mkdir(parents=True, exist_ok=True)
    destination = binary_dir / name
    if destination.is_file() and not update:
        return binary_dir
    env = os.environ.copy()
    env["GOBIN"] = str(binary_dir)
    env["PATH"] = str(binary_dir) + os.pathsep + env.get("PATH", "")
    run([go, "install", GO_TOOL_MODULES[name]], env=env)
    if not destination.is_file():
        raise SystemExit(f"go install completed but did not create {destination}")
    return binary_dir


def install_tool(name: str) -> int:
    normalized = TOOL_ALIASES.get(name.lower(), name.lower())
    go_tool = next(
        (tool for tool, _ in GO_TOOLS if tool.lower() == normalized),
        None,
    )
    if go_tool:
        install_system_requirements(
            ["golang-go"] if not shutil.which("go") else [], False)
        binary_dir = install_one_go_tool(go_tool)
        print(f"Installed {go_tool} into {binary_dir}")
        return 0

    package = TOOL_PACKAGES.get(normalized)
    if package is None:
        raise SystemExit(f"No automatic installer mapping exists for tool: {name}")
    package_binaries = SYSTEM_PACKAGES[package]
    if any(shutil.which(binary) for binary in package_binaries):
        print(f"{name} is already installed.")
        return 0
    install_system_requirements([package], False)
    if not any(shutil.which(binary) for binary in package_binaries):
        raise SystemExit(
            f"Installed package {package}, but none of its expected executables "
            f"were found: {', '.join(package_binaries)}"
        )
    print(f"Installed {name} via package {package}.")
    return 0


def verify_installation(binary_dir: Path) -> None:
    missing = [
        package for package, binaries in SYSTEM_PACKAGES.items()
        if not any(shutil.which(binary) for binary in binaries)
    ]
    missing.extend(
        name for name, _ in GO_TOOLS
        if not (binary_dir / name).is_file()
    )
    if missing:
        raise SystemExit(
            "Installation is incomplete; missing tools: " + ", ".join(missing)
        )
    if not any(path.is_file() for path in WORDLIST_CANDIDATES):
        raise SystemExit(
            "No scanner wordlist found after installing dirb; expected one of: "
            + ", ".join(str(path) for path in WORDLIST_CANDIDATES)
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Set up the BountyFlow engine and its Kali runtime."
    )
    parser.add_argument(
        "--skip-apt",
        action="store_true",
        help="Do not install missing system packages.",
    )
    parser.add_argument(
        "--update-tools",
        action="store_true",
        help="Update all Go-based scanner binaries, not only missing ones.",
    )
    parser.add_argument(
        "--skip-template-update",
        action="store_true",
        help="Do not download or update Nuclei templates.",
    )
    parser.add_argument(
        "--tool",
        help="Install only the named missing stage executable.",
    )
    args = parser.parse_args()

    if platform.system() != "Linux" or not is_debian_based():
        raise SystemExit("Run this installer on Kali Linux or a Debian-based Linux system.")
    if os.geteuid() == 0:
        raise SystemExit("Run as your normal user; the installer invokes sudo only for apt.")
    if sys.version_info < (3, 10):
        raise SystemExit("Python 3.10 or newer is required.")
    if not ENGINE_REQUIREMENTS.is_file():
        raise SystemExit(f"Missing engine requirements: {ENGINE_REQUIREMENTS}")

    if args.tool:
        return install_tool(args.tool)

    install_system_requirements(missing_system_requirements(), args.skip_apt)

    if ACTIVE_VENV:
        venv_python = Path(sys.executable)
    else:
        VENV_PATH.parent.mkdir(parents=True, exist_ok=True)
        venv_python = VENV_PATH / "bin" / "python"
        if venv_python.is_file():
            run([sys.executable, "-m", "venv", "--upgrade", str(VENV_PATH)])
        else:
            run([sys.executable, "-m", "venv", str(VENV_PATH)])

    print(f"Installing engine packages into: {VENV_PATH}", flush=True)
    run([str(venv_python), "-m", "pip", "install", "--upgrade", "pip"])
    run([str(venv_python), "-m", "pip", "install", "-r", str(ENGINE_REQUIREMENTS)])
    binary_dir = install_go_tools(update=args.update_tools)
    tool_env = os.environ.copy()
    tool_env["PATH"] = str(binary_dir) + os.pathsep + tool_env.get("PATH", "")
    if not args.skip_template_update:
        run([str(binary_dir / "nuclei"), "-update-templates"], env=tool_env)
    verify_installation(binary_dir)
    run(
        [
            str(venv_python),
            "-c",
            "import curses, requests, selenium; import utils",
        ],
        cwd=PROJECT_ROOT,
    )
    print("\nInstallation complete.")
    print("Installed scanners: " + ", ".join(
        name for name, _ in GO_TOOLS
    ))
    print(f"Scanner PATH: {binary_dir}")
    print(f"Launch with: bash {PROJECT_ROOT / 'run.sh'} [scope.csv] [passive|chaos]")
    print(f"Resume with: bash {PROJECT_ROOT / 'run.sh'} [scope.csv] [passive|chaos] --resume")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
