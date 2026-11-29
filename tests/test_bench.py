"""The benchmark reports FIPS 203 sizes and a non-empty environment label."""

import pytest

from mlkem_demo.bench import benchmark, format_report
from mlkem_demo.fips203 import FIPS_203_PARAMETER_SETS


def test_benchmark_reports_sizes_and_environment():
    report = benchmark(iterations=2, warmup=1, parameter_sets=("ML-KEM-768",))
    result = report.results[0]
    published = FIPS_203_PARAMETER_SETS["ML-KEM-768"]
    assert result.encapsulation_key_bytes == published.encapsulation_key
    assert result.decapsulation_key_bytes == published.decapsulation_key
    assert result.ciphertext_bytes == published.ciphertext
    assert result.shared_secret_bytes == published.shared_secret
    assert result.keygen.samples == 2
    assert result.keygen.median_us > 0
    assert result.encaps.min_us > 0
    assert result.decaps.min_us > 0
    assert result.keygen.min_us <= result.keygen.median_us

    text = format_report(report)
    assert "ML-KEM-768" in text
    assert "encapsulation_key_bytes: 1184" in text
    assert "ciphertext_bytes: 1088" in text
    assert "shared_secret_bytes: 32" in text
    assert "liboqs:" in text
    assert "cpu:" in text
    assert "median and minimum of the samples below" in text
    assert "includes CPython and liboqs-python overhead" in text
    assert report.environment["liboqs"]
    assert report.environment["cpu"]


def test_benchmark_rejects_zero_iterations():
    with pytest.raises(ValueError):
        benchmark(iterations=0, warmup=0, parameter_sets=("ML-KEM-512",))
