"""Round trips and implicit rejection for every ML-KEM parameter set."""

import pytest

from mlkem_demo.fips203 import PARAMETER_SET_NAMES
from mlkem_demo.kem import decaps, encaps, keygen, round_trip


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_round_trip_shared_secrets_match(name):
    result = round_trip(name)
    assert result.shared_secrets_equal
    assert result.shared_secret_sender == result.shared_secret_receiver


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_two_encapsulations_differ(name):
    keys = keygen(name)
    first = encaps(name, keys.encapsulation_key)
    second = encaps(name, keys.encapsulation_key)
    assert first.ciphertext != second.ciphertext
    assert first.shared_secret != second.shared_secret
    assert decaps(name, keys.decapsulation_key, first.ciphertext) == first.shared_secret
    assert decaps(name, keys.decapsulation_key, second.ciphertext) == second.shared_secret


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_tampered_ciphertext_implicit_rejection(name):
    """A correct-length modified ciphertext decapsulates to a different secret.

    FIPS 203 decapsulation does not return an error for this case. It returns
    a fresh shared-secret-sized value (implicit rejection). Repeating decaps
    on the same modified ciphertext returns the same value.
    """
    keys = keygen(name)
    encapsulated = encaps(name, keys.encapsulation_key)
    tampered = bytearray(encapsulated.ciphertext)
    tampered[0] ^= 0xFF
    tampered_bytes = bytes(tampered)
    assert tampered_bytes != encapsulated.ciphertext
    assert len(tampered_bytes) == len(encapsulated.ciphertext)

    rejected_once = decaps(name, keys.decapsulation_key, tampered_bytes)
    rejected_twice = decaps(name, keys.decapsulation_key, tampered_bytes)

    assert len(rejected_once) == len(encapsulated.shared_secret)
    assert rejected_once != encapsulated.shared_secret
    assert rejected_once == rejected_twice
    assert decaps(name, keys.decapsulation_key, encapsulated.ciphertext) == (
        encapsulated.shared_secret
    )


@pytest.mark.parametrize("name", PARAMETER_SET_NAMES)
def test_wrong_ciphertext_length_is_rejected(name):
    keys = keygen(name)
    encapsulated = encaps(name, keys.encapsulation_key)
    with pytest.raises(ValueError):
        decaps(name, keys.decapsulation_key, encapsulated.ciphertext + b"\x00")
    with pytest.raises(ValueError):
        decaps(name, keys.decapsulation_key, encapsulated.ciphertext[:-1])


def test_encapsulation_key_from_another_parameter_set_is_rejected():
    keys = keygen("ML-KEM-512")
    with pytest.raises(ValueError):
        encaps("ML-KEM-768", keys.encapsulation_key)


def test_unknown_parameter_set_is_rejected():
    with pytest.raises(ValueError):
        keygen("ML-KEM-256")
