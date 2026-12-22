"""Run stage tools and install a missing executable once before retrying."""

import os
import subprocess
import sys
from pathlib import Path


ENGINE_DIR = Path(__file__).resolve().parent
DEFAULT_VENV = Path.home() / ".local" / "share" / "bountyflow" / "venv"


def _tool_bin_dir() -> Path:
    configured_venv = (
        os.environ.get("BOUNTYFLOW_VENV")
        or os.environ.get("VIRTUAL_ENV")
    )
    venv = Path(configured_venv) if configured_venv else (
        Path(sys.prefix) if sys.prefix != sys.base_prefix else DEFAULT_VENV
    )
    return venv / "bin"


def run_tool(command, **kwargs):
    """Run a command; install its missing executable via install.py and retry."""
    env = dict(os.environ)
    requested_env = kwargs.pop("env", None)
    if requested_env is not None:
        env.update(requested_env)
    binary_dir = _tool_bin_dir()
    env["PATH"] = str(binary_dir) + os.pathsep + env.get("PATH", "")

    try:
        return subprocess.run(command, env=env, **kwargs)
    except FileNotFoundError:
        print(
            f"[tooling] {command[0]} is missing; invoking install.py.",
            flush=True,
        )
        installer = subprocess.run(
            [
                sys.executable,
                str(ENGINE_DIR / "install.py"),
                "--tool",
                Path(str(command[0])).name,
            ],
            cwd=ENGINE_DIR,
            capture_output=True,
            text=True,
            env=env,
        )
        if installer.returncode:
            reason = (installer.stderr or installer.stdout or "").strip()
            raise FileNotFoundError(
                f"{command[0]} is missing; automatic installation failed "
                f"(exit {installer.returncode})"
                + (f": {reason[-1500:]}" if reason else "")
            )
        return subprocess.run(command, env=env, **kwargs)
