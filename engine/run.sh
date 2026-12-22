#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_PATH="${BOUNTYFLOW_VENV:-${VIRTUAL_ENV:-${HOME}/.local/share/bountyflow/venv}}"

if [[ "${EUID}" -eq 0 ]]; then
    echo "Do not run BountyFlow as root; run it as your normal Kali user." >&2
    exit 1
fi

if [[ ! -x "${VENV_PATH}/bin/python" ]]; then
    echo "No usable Linux Python environment at ${VENV_PATH}." >&2
    echo "A Windows .scoperunner venv cannot be used from Kali/WSL." >&2
    echo "Run: python3 \"${PROJECT_ROOT}/install.py\"" >&2
    exit 1
fi

export PYTHONUNBUFFERED=1
exec "${VENV_PATH}/bin/python" "${PROJECT_ROOT}/orchestrator.py" "$@"
