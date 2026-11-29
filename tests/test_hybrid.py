"""Hybrid ML-KEM + X25519 + HKDF + AES-256-GCM round trip and tamper checks."""

from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidTag

from mlkem_demo.fips203 import PARAMETER_SET_NAMES
from mlkem_demo.hybrid import (
    decode_envelope,
    decrypt,
    derive_hybrid_key,
    encode_envelope,
    encrypt,
    generate_recipient_keys,
)


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
@pytest.mark.parametrize("plaintext", [b"", b"hybrid demonstration message", b"\x00\xff" * 50])
def test_round_trip(name, plaintext):
    recipient = generate_recipient_keys(name)
    envelope = encrypt(recipient, plaintext, associated_data=b"context")
    assert decrypt(recipient, envelope, associated_data=b"context") == plaintext
    encoded = encode_envelope(envelope)
    assert decode_envelope(encoded) == envelope
    assert decrypt(recipient, decode_envelope(encoded), associated_data=b"context") == plaintext


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_aes_gcm_tag_tamper_is_detected(name):
    recipient = generate_recipient_keys(name)
    envelope = encrypt(recipient, b"authenticate this")
    flipped = bytearray(envelope.aes_ciphertext)
    flipped[-1] ^= 0x01
    tampered = replace(envelope, aes_ciphertext=bytes(flipped))
    with pytest.raises(InvalidTag):
        decrypt(recipient, tampered)


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_aes_gcm_ciphertext_tamper_is_detected(name):
    recipient = generate_recipient_keys(name)
    envelope = encrypt(recipient, b"authenticate this body")
    flipped = bytearray(envelope.aes_ciphertext)
    flipped[0] ^= 0x01
    tampered = replace(envelope, aes_ciphertext=bytes(flipped))
    with pytest.raises(InvalidTag):
        decrypt(recipient, tampered)


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_tampered_mlkem_ciphertext_fails_gcm(name):
    """Implicit rejection changes the AES key, so GCM authentication fails."""
    recipient = generate_recipient_keys(name)
    envelope = encrypt(recipient, b"bound to both secrets")
    flipped = bytearray(envelope.mlkem_ciphertext)
    flipped[-1] ^= 0x01
    tampered = replace(envelope, mlkem_ciphertext=bytes(flipped))
    with pytest.raises(InvalidTag):
        decrypt(recipient, tampered)


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_associated_data_mismatch_is_detected(name):
    recipient = generate_recipient_keys(name)
    envelope = encrypt(recipient, b"associated", associated_data=b"a")
    with pytest.raises(InvalidTag):
        decrypt(recipient, envelope, associated_data=b"b")


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_other_x25519_key_fails_authentication(name):
    recipient = generate_recipient_keys(name)
    other = generate_recipient_keys(name)
    envelope = encrypt(recipient, b"needs the recipient x25519 key")
    swapped = replace(
        recipient,
        x25519_public_key=other.x25519_public_key,
        x25519_private_key=other.x25519_private_key,
    )
    with pytest.raises(InvalidTag):
        decrypt(swapped, envelope)


def test_hkdf_combiner_is_deterministic_and_uses_both_secrets():
    mlkem = bytes(range(32))
    x25519 = bytes(range(32, 64))
    derived = derive_hybrid_key(mlkem, x25519, "ML-KEM-768")
    assert len(derived) == 32
    assert derive_hybrid_key(mlkem, x25519, "ML-KEM-768") == derived
    assert derive_hybrid_key(bytes([mlkem[0] ^ 1]) + mlkem[1:], x25519, "ML-KEM-768") != derived
    assert derive_hybrid_key(mlkem, bytes([x25519[0] ^ 1]) + x25519[1:], "ML-KEM-768") != derived
    assert derive_hybrid_key(mlkem, x25519, "ML-KEM-512") != derived


def test_truncated_envelope_is_rejected():
    recipient = generate_recipient_keys("ML-KEM-768")
    blob = encode_envelope(encrypt(recipient, b"short"))
    with pytest.raises(ValueError):
        decode_envelope(blob[:-1])
    with pytest.raises(ValueError):
        decode_envelope(b"nope")
