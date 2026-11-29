"""Versions and machine labels printed with every measurement."""

import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone

import cryptography
import oqs

from mlkem_demo import __version__


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _cc_version() -> str:
    compiler = shutil.which("cc")
    if compiler is None:
        return "not-found"
    try:
        completed = subprocess.run(
            [compiler, "--version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    line = (completed.stdout or completed.stderr).splitlines()
    return line[0] if line else "unknown"


def environment() -> dict[str, str]:
    """Identify the library build and the machine a measurement ran on."""
    python_version = oqs.oqs_python_version()
    install_path = os.environ.get("OQS_INSTALL_PATH")
    return {
        "mlkem_demo": __version__,
        "recorded_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hostname": platform.node(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu": _cpu_model(),
        "logical_cpus": str(os.cpu_count() or 0),
        "cc": _cc_version(),
        "python": platform.python_version(),
        "liboqs": oqs.oqs_version(),
        "liboqs_python": python_version if python_version is not None else "unknown",
        "cryptography": cryptography.__version__,
        "oqs_install_path": install_path if install_path else "unset",
    }


def format_environment(values: dict[str, str] | None = None) -> str:
    """Render ``environment`` as ``key: value`` lines."""
    data = values if values is not None else environment()
    return "\n".join(f"{key}: {data[key]}" for key in data)
