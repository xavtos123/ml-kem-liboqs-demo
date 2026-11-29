"""CLI commands used by the README."""

import subprocess
import sys

import pytest

from mlkem_demo.fips203 import PARAMETER_SET_NAMES


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "mlkem_demo", *args],
        check=False,
        capture_output=True,
        text=True,
    )


def test_info_prints_fips_203_sizes_and_versions():
    result = _run("info")
    assert result.returncode == 0, result.stderr
    for token in (
        "liboqs:",
        "liboqs_python:",
        "ML-KEM-512:",
        "encapsulation_key: 800",
        "decapsulation_key: 1632",
        "ciphertext: 768",
        "shared_secret: 32",
        "nist_category: 1",
        "ML-KEM-768:",
        "encapsulation_key: 1184",
        "decapsulation_key: 2400",
        "ciphertext: 1088",
        "nist_category: 3",
        "ML-KEM-1024:",
        "encapsulation_key: 1568",
        "decapsulation_key: 3168",
        "ciphertext: 1568",
        "nist_category: 5",
        "lengths_match_fips_203_table_3: true",
    ):
        assert token in result.stdout


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_kem_round_trip_command(name):
    result = _run("kem", "--parameter-set", name)
    assert result.returncode == 0, result.stderr
    assert "shared_secrets_equal: true" in result.stdout


def test_hybrid_command_round_trip():
    result = _run(
        "hybrid",
        "--parameter-set",
        "ML-KEM-768",
        "--message",
        "hybrid demonstration message",
    )
    assert result.returncode == 0, result.stderr
    assert "round_trip_equal: true" in result.stdout
    assert "nonce_bytes: 12" in result.stdout
    assert "ephemeral_x25519_public_key_bytes: 32" in result.stdout


def test_bench_command_labels_environment():
    result = _run("bench", "--iterations", "2", "--warmup", "1")
    assert result.returncode == 0, result.stderr
    assert "environment:" in result.stdout
    assert "cpu:" in result.stdout
    assert "liboqs:" in result.stdout
    assert "iterations: 2" in result.stdout
    assert "keygen_median_us:" in result.stdout


def test_unknown_parameter_set_exits_nonzero():
    result = _run("kem", "--parameter-set", "ML-KEM-256")
    assert result.returncode != 0
