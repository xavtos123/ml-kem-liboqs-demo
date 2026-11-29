"""Sizes published in FIPS 203 Table 3.

The integers below are transcribed from NIST FIPS 203, "Module-Lattice-Based
Key-Encapsulation Mechanism Standard", August 13, 2024, Table 3 ("Sizes (in
bytes) of keys and ciphertexts of ML-KEM"). NIST security categories are the
assignments in Section 8 of the same publication. They are included so tests
can compare liboqs output with the published table. This module does not
measure security.

FIPS 203 uses "encapsulation key" and "decapsulation key". liboqs reports the
same lengths as ``length_public_key`` and ``length_secret_key``.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ParameterSetSizes:
    """Byte lengths and the NIST category assigned to one parameter set."""

    name: str
    encapsulation_key: int
    decapsulation_key: int
    ciphertext: int
    shared_secret: int
    nist_category: int


# Table 3 and Section 8 of FIPS 203 (August 13, 2024).
FIPS_203_PARAMETER_SETS: dict[str, ParameterSetSizes] = {
    "ML-KEM-512": ParameterSetSizes(
        name="ML-KEM-512",
        encapsulation_key=800,
        decapsulation_key=1632,
        ciphertext=768,
        shared_secret=32,
        nist_category=1,
    ),
    "ML-KEM-768": ParameterSetSizes(
        name="ML-KEM-768",
        encapsulation_key=1184,
        decapsulation_key=2400,
        ciphertext=1088,
        shared_secret=32,
        nist_category=3,
    ),
    "ML-KEM-1024": ParameterSetSizes(
        name="ML-KEM-1024",
        encapsulation_key=1568,
        decapsulation_key=3168,
        ciphertext=1568,
        shared_secret=32,
        nist_category=5,
    ),
}

PARAMETER_SET_NAMES: tuple[str, ...] = tuple(FIPS_203_PARAMETER_SETS)


def require_parameter_set(name: str) -> ParameterSetSizes:
    """Return the published sizes for ``name`` or raise ``ValueError``."""
    try:
        return FIPS_203_PARAMETER_SETS[name]
    except KeyError:
        known = ", ".join(PARAMETER_SET_NAMES)
        raise ValueError(
            f"unknown ML-KEM parameter set {name!r}; expected one of: {known}"
        ) from None
