"""Compare liboqs lengths with the sizes published in FIPS 203 Table 3.

The tuples in ``PUBLISHED`` are the oracle: encapsulation key, decapsulation
key, ciphertext, shared secret, and the NIST security category from FIPS 203
(August 13, 2024), Table 3 and Section 8. They are written out here so a
change to ``mlkem_demo.fips203`` cannot silently move the expected values.
"""

import pytest

from mlkem_demo.fips203 import FIPS_203_PARAMETER_SETS
from mlkem_demo.kem import liboqs_lengths, round_trip

# encapsulation key, decapsulation key, ciphertext, shared secret, NIST category
PUBLISHED = {
    "ML-KEM-512": (800, 1632, 768, 32, 1),
    "ML-KEM-768": (1184, 2400, 1088, 32, 3),
    "ML-KEM-1024": (1568, 3168, 1568, 32, 5),
}


def test_transcribed_table_matches_fips_203_literals():
    assert set(FIPS_203_PARAMETER_SETS) == set(PUBLISHED)
    for name, (ek, dk, ct, ss, category) in PUBLISHED.items():
        row = FIPS_203_PARAMETER_SETS[name]
        assert row.encapsulation_key == ek
        assert row.decapsulation_key == dk
        assert row.ciphertext == ct
        assert row.shared_secret == ss
        assert row.nist_category == category


@pytest.mark.parametrize("name", list(PUBLISHED))
def test_liboqs_lengths_match_fips_203(name):
    ek, dk, ct, ss, category = PUBLISHED[name]
    measured = liboqs_lengths(name)
    assert measured.encapsulation_key == ek
    assert measured.decapsulation_key == dk
    assert measured.ciphertext == ct
    assert measured.shared_secret == ss
    assert measured.claimed_nist_level == category

    result = round_trip(name)
    assert len(result.encapsulation_key) == ek
    assert len(result.decapsulation_key) == dk
    assert len(result.ciphertext) == ct
    assert len(result.shared_secret_sender) == ss
    assert len(result.shared_secret_receiver) == ss
