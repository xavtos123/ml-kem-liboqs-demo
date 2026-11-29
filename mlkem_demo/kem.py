"""ML-KEM key generation, encapsulation, and decapsulation via liboqs.

The cryptographic operations are performed by liboqs (through liboqs-python).
This module checks parameter-set names and buffer lengths, then returns the
bytes liboqs produced.

FIPS 203 decapsulation uses implicit rejection: a ciphertext of the correct
length that fails the re-encryption check still produces a 32-byte shared
secret. That value is a function of the decapsulation key and the ciphertext,
and it does not match the sender's shared secret. ``decaps`` returns that
value. It does not try to detect rejection itself. A ciphertext of the wrong
length is rejected by liboqs-python before decapsulation, with ``ValueError``.
"""

import hmac
from dataclasses import dataclass

import oqs

from mlkem_demo.fips203 import ParameterSetSizes, require_parameter_set


@dataclass(frozen=True, slots=True)
class KeyPair:
    """An ML-KEM encapsulation key and the matching decapsulation key."""

    parameter_set: str
    encapsulation_key: bytes
    decapsulation_key: bytes

    def __repr__(self) -> str:
        return (
            f"KeyPair(parameter_set={self.parameter_set!r}, "
            f"encapsulation_key_len={len(self.encapsulation_key)}, "
            f"decapsulation_key_len={len(self.decapsulation_key)})"
        )


@dataclass(frozen=True, slots=True)
class Encapsulation:
    """Ciphertext and shared secret returned by ML-KEM.Encaps."""

    parameter_set: str
    ciphertext: bytes
    shared_secret: bytes

    def __repr__(self) -> str:
        return (
            f"Encapsulation(parameter_set={self.parameter_set!r}, "
            f"ciphertext_len={len(self.ciphertext)}, "
            f"shared_secret_len={len(self.shared_secret)})"
        )


@dataclass(frozen=True, slots=True)
class RoundTrip:
    """One local keygen, encaps, and decaps, with both shared secrets."""

    parameter_set: str
    encapsulation_key: bytes
    decapsulation_key: bytes
    ciphertext: bytes
    shared_secret_sender: bytes
    shared_secret_receiver: bytes

    @property
    def shared_secrets_equal(self) -> bool:
        """Compare the two shared secrets without short-circuiting on the first byte."""
        return hmac.compare_digest(self.shared_secret_sender, self.shared_secret_receiver)

    def __repr__(self) -> str:
        return (
            f"RoundTrip(parameter_set={self.parameter_set!r}, "
            f"shared_secrets_equal={self.shared_secrets_equal})"
        )


@dataclass(frozen=True, slots=True)
class LiboqsLengths:
    """Lengths and the claimed NIST category reported by this liboqs build."""

    parameter_set: str
    encapsulation_key: int
    decapsulation_key: int
    ciphertext: int
    shared_secret: int
    claimed_nist_level: int
    alg_version: str


def _lengths_match(published: ParameterSetSizes, actual: LiboqsLengths) -> bool:
    return (
        actual.encapsulation_key == published.encapsulation_key
        and actual.decapsulation_key == published.decapsulation_key
        and actual.ciphertext == published.ciphertext
        and actual.shared_secret == published.shared_secret
        and actual.claimed_nist_level == published.nist_category
    )


def liboqs_lengths(parameter_set: str) -> LiboqsLengths:
    """Read the lengths liboqs advertises for ``parameter_set``."""
    published = require_parameter_set(parameter_set)
    with oqs.KeyEncapsulation(parameter_set) as kem:
        details = kem.details
    actual = LiboqsLengths(
        parameter_set=parameter_set,
        encapsulation_key=int(details["length_public_key"]),
        decapsulation_key=int(details["length_secret_key"]),
        ciphertext=int(details["length_ciphertext"]),
        shared_secret=int(details["length_shared_secret"]),
        claimed_nist_level=int(details["claimed_nist_level"]),
        alg_version=str(details["version"]),
    )
    if not _lengths_match(published, actual):
        raise RuntimeError(
            f"liboqs lengths for {parameter_set} do not match FIPS 203 Table 3: "
            f"liboqs={actual}, published={published}"
        )
    return actual


def keygen(parameter_set: str) -> KeyPair:
    """Generate an ML-KEM key pair. The encapsulation key is the public value."""
    require_parameter_set(parameter_set)
    with oqs.KeyEncapsulation(parameter_set) as kem:
        encapsulation_key = kem.generate_keypair()
        decapsulation_key = kem.export_secret_key()
    return KeyPair(
        parameter_set=parameter_set,
        encapsulation_key=encapsulation_key,
        decapsulation_key=decapsulation_key,
    )


def encaps(parameter_set: str, encapsulation_key: bytes) -> Encapsulation:
    """Encapsulate a fresh shared secret to ``encapsulation_key``."""
    published = require_parameter_set(parameter_set)
    if len(encapsulation_key) != published.encapsulation_key:
        raise ValueError(
            f"{parameter_set} encapsulation key must be "
            f"{published.encapsulation_key} bytes, got {len(encapsulation_key)}"
        )
    with oqs.KeyEncapsulation(parameter_set) as kem:
        ciphertext, shared_secret = kem.encap_secret(encapsulation_key)
    return Encapsulation(
        parameter_set=parameter_set,
        ciphertext=ciphertext,
        shared_secret=shared_secret,
    )


def decaps(parameter_set: str, decapsulation_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate ``ciphertext``.

    A wrong-length ciphertext raises ``ValueError``. A correct-length
    ciphertext that was modified returns the implicit-rejection shared secret
    from liboqs, which differs from the sender's shared secret.
    """
    published = require_parameter_set(parameter_set)
    if len(decapsulation_key) != published.decapsulation_key:
        raise ValueError(
            f"{parameter_set} decapsulation key must be "
            f"{published.decapsulation_key} bytes, got {len(decapsulation_key)}"
        )
    if len(ciphertext) != published.ciphertext:
        raise ValueError(
            f"{parameter_set} ciphertext must be "
            f"{published.ciphertext} bytes, got {len(ciphertext)}"
        )
    with oqs.KeyEncapsulation(parameter_set, decapsulation_key) as kem:
        return kem.decap_secret(ciphertext)


def round_trip(parameter_set: str) -> RoundTrip:
    """Generate a key pair, encapsulate, and decapsulate on this machine."""
    keys = keygen(parameter_set)
    encapsulated = encaps(parameter_set, keys.encapsulation_key)
    receiver = decaps(
        parameter_set, keys.decapsulation_key, encapsulated.ciphertext
    )
    return RoundTrip(
        parameter_set=parameter_set,
        encapsulation_key=keys.encapsulation_key,
        decapsulation_key=keys.decapsulation_key,
        ciphertext=encapsulated.ciphertext,
        shared_secret_sender=encapsulated.shared_secret,
        shared_secret_receiver=receiver,
    )
