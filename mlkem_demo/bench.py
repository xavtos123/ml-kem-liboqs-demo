"""Single-process timings for ML-KEM keygen, encaps, and decaps.

Each sample times one liboqs operation. Constructing the ``KeyEncapsulation``
object is outside the timer. The numbers include the liboqs-python binding and
the CPython call overhead of that one call. They are not a C-only cycle count,
and they are not comparable to a result from another machine unless that
machine's environment block is shown beside them.
"""

import time
from dataclasses import dataclass

import oqs

from mlkem_demo.fips203 import PARAMETER_SET_NAMES, require_parameter_set
from mlkem_demo.runtime import environment


@dataclass(frozen=True, slots=True)
class OperationTiming:
    """Median and minimum of one operation, in microseconds."""

    samples: int
    median_us: float
    min_us: float


@dataclass(frozen=True, slots=True)
class ParameterSetBenchmark:
    """Sizes and timings for one ML-KEM parameter set."""

    parameter_set: str
    encapsulation_key_bytes: int
    decapsulation_key_bytes: int
    ciphertext_bytes: int
    shared_secret_bytes: int
    keygen: OperationTiming
    encaps: OperationTiming
    decaps: OperationTiming


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """A benchmark run and the environment it was measured on."""

    environment: dict[str, str]
    iterations: int
    warmup: int
    results: tuple[ParameterSetBenchmark, ...]


def benchmark(
    iterations: int = 100,
    warmup: int = 10,
    parameter_sets: tuple[str, ...] = PARAMETER_SET_NAMES,
) -> BenchmarkReport:
    """Time ``iterations`` calls of each operation after ``warmup`` discarded calls."""
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if warmup < 0:
        raise ValueError("warmup must be at least 0")
    for name in parameter_sets:
        require_parameter_set(name)
    results = tuple(
        _benchmark_one(name, iterations, warmup) for name in parameter_sets
    )
    return BenchmarkReport(
        environment=environment(),
        iterations=iterations,
        warmup=warmup,
        results=results,
    )


def format_report(report: BenchmarkReport) -> str:
    """Plain-text report. Timings are microseconds with two digits after the decimal."""
    lines = ["environment:"]
    for key, value in report.environment.items():
        lines.append(f"  {key}: {value}")
    lines.append(f"iterations: {report.iterations}")
    lines.append(f"warmup: {report.warmup}")
    lines.append(
        "timer: time.perf_counter around one liboqs-python call; "
        "KeyEncapsulation construction is not included"
    )
    lines.append(
        "note: single process; median and minimum of the samples below; "
        "includes CPython and liboqs-python overhead"
    )
    for result in report.results:
        lines.append(result.parameter_set)
        lines.append(f"  encapsulation_key_bytes: {result.encapsulation_key_bytes}")
        lines.append(f"  decapsulation_key_bytes: {result.decapsulation_key_bytes}")
        lines.append(f"  ciphertext_bytes: {result.ciphertext_bytes}")
        lines.append(f"  shared_secret_bytes: {result.shared_secret_bytes}")
        lines.append(f"  keygen_median_us: {_us(result.keygen.median_us)}")
        lines.append(f"  keygen_min_us: {_us(result.keygen.min_us)}")
        lines.append(f"  encaps_median_us: {_us(result.encaps.median_us)}")
        lines.append(f"  encaps_min_us: {_us(result.encaps.min_us)}")
        lines.append(f"  decaps_median_us: {_us(result.decaps.median_us)}")
        lines.append(f"  decaps_min_us: {_us(result.decaps.min_us)}")
    return "\n".join(lines)


def _benchmark_one(parameter_set: str, iterations: int, warmup: int) -> ParameterSetBenchmark:
    with oqs.KeyEncapsulation(parameter_set) as recipient:
        for _ in range(warmup):
            recipient.generate_keypair()
        keygen_samples = _time_calls(iterations, recipient.generate_keypair)
        encapsulation_key = recipient.generate_keypair()
        decapsulation_key = recipient.export_secret_key()
        encapsulation_key_bytes = len(encapsulation_key)
        decapsulation_key_bytes = len(decapsulation_key)

    with oqs.KeyEncapsulation(parameter_set) as sender:
        for _ in range(warmup):
            sender.encap_secret(encapsulation_key)
        encaps_samples: list[float] = []
        ciphertext = b""
        shared_secret = b""
        for _ in range(iterations):
            started = time.perf_counter()
            ciphertext, shared_secret = sender.encap_secret(encapsulation_key)
            encaps_samples.append((time.perf_counter() - started) * 1_000_000)
        ciphertext_bytes = len(ciphertext)
        shared_secret_bytes = len(shared_secret)

    with oqs.KeyEncapsulation(parameter_set, decapsulation_key) as opener:
        recovered = opener.decap_secret(ciphertext)
        if recovered != shared_secret:
            raise RuntimeError(
                f"{parameter_set} decapsulation did not reproduce the encapsulated secret"
            )
        for _ in range(warmup):
            opener.decap_secret(ciphertext)
        decaps_samples = _time_calls(iterations, lambda: opener.decap_secret(ciphertext))

    return ParameterSetBenchmark(
        parameter_set=parameter_set,
        encapsulation_key_bytes=encapsulation_key_bytes,
        decapsulation_key_bytes=decapsulation_key_bytes,
        ciphertext_bytes=ciphertext_bytes,
        shared_secret_bytes=int(shared_secret_bytes),
        keygen=OperationTiming(iterations, _median(keygen_samples), min(keygen_samples)),
        encaps=OperationTiming(iterations, _median(encaps_samples), min(encaps_samples)),
        decaps=OperationTiming(iterations, _median(decaps_samples), min(decaps_samples)),
    )


def _time_calls(iterations: int, operation) -> list[float]:
    samples: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        operation()
        samples.append((time.perf_counter() - started) * 1_000_000)
    return samples


def _median(samples_us: list[float]) -> float:
    ordered = sorted(samples_us)
    count = len(ordered)
    midpoint = count // 2
    if count % 2 == 1:
        return ordered[midpoint]
    return (ordered[midpoint - 1] + ordered[midpoint]) / 2


def _us(value: float) -> str:
    return f"{value:.2f}"
