"""Run stage tools and install a missing executable once before retrying."""

import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path


ENGINE_DIR = Path(__file__).resolve().parent
DEFAULT_VENV = Path.home() / ".local" / "share" / "bountyflow" / "venv"
_install_lock = threading.Lock()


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
        lock_path = ENGINE_DIR / "output" / ".status" / "tool-install.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with _install_lock, lock_path.open("a+") as lock_file:
            try:
                import fcntl
            except ImportError:
                fcntl = None
            if fcntl:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                if not shutil.which(str(command[0]), path=env["PATH"]):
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
                        env=env,
                    )
                    if installer.returncode:
                        raise FileNotFoundError(
                            f"{command[0]} is missing; automatic installation failed "
                            f"(exit {installer.returncode}); see installer output above"
                        )
            finally:
                if fcntl:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        return subprocess.run(command, env=env, **kwargs)
