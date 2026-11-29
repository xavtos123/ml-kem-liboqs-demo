"""Demonstration hybrid: ML-KEM combined with X25519, then AES-256-GCM.

The combiner is local to this demo. It is HKDF-SHA-256 over the concatenation
of the ML-KEM shared secret and the X25519 shared secret:

    aes_key = HKDF-SHA256(
        ikm = ss_mlkem || ss_x25519,
        salt = b"mlkem-demo/hybrid-v1",
        info = b"mlkem-demo/aes-256-gcm/" || parameter_set,
        length = 32,
    )

This is not X-Wing, not the hybrid construction in a TLS draft, and not an
implementation of SP 800-56C inside a validated module. The salt and info
strings exist so a key from this demo is not an unlabeled hash of the two
secrets.

Each ``encrypt`` call runs a fresh ML-KEM encapsulation and a fresh ephemeral
X25519 key agreement, then encrypts with AES-256-GCM under a new 12-byte
nonce. The recipient's ML-KEM decapsulation key and X25519 private key stay
on the recipient. AES-GCM authentication is what detects tampering: ML-KEM
implicit rejection alone returns a different shared secret and does not raise.
"""

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mlkem_demo.fips203 import PARAMETER_SET_NAMES, require_parameter_set
from mlkem_demo.kem import decaps, encaps, keygen

HYBRID_SALT = b"mlkem-demo/hybrid-v1"
HYBRID_INFO_PREFIX = b"mlkem-demo/aes-256-gcm/"
ENVELOPE_MAGIC = b"MLHY"
ENVELOPE_VERSION = 1
X25519_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
AES_KEY_BYTES = 32

_PARAM_TO_INDEX = {name: index for index, name in enumerate(PARAMETER_SET_NAMES, start=1)}
_INDEX_TO_PARAM = {index: name for name, index in _PARAM_TO_INDEX.items()}


@dataclass(frozen=True, slots=True)
class RecipientKeys:
    """Recipient long-term ML-KEM key pair and X25519 key pair."""

    parameter_set: str
    mlkem_encapsulation_key: bytes
    mlkem_decapsulation_key: bytes
    x25519_public_key: bytes
    x25519_private_key: bytes

    def __repr__(self) -> str:
        return (
            f"RecipientKeys(parameter_set={self.parameter_set!r}, "
            f"mlkem_encapsulation_key_len={len(self.mlkem_encapsulation_key)}, "
            f"x25519_public_key_len={len(self.x25519_public_key)})"
        )


@dataclass(frozen=True, slots=True)
class Envelope:
    """One hybrid ciphertext. ``aes_ciphertext`` includes the 16-byte GCM tag."""

    parameter_set: str
    mlkem_ciphertext: bytes
    ephemeral_x25519_public_key: bytes
    nonce: bytes
    aes_ciphertext: bytes

    def __repr__(self) -> str:
        return (
            f"Envelope(parameter_set={self.parameter_set!r}, "
            f"mlkem_ciphertext_len={len(self.mlkem_ciphertext)}, "
            f"aes_ciphertext_len={len(self.aes_ciphertext)})"
        )


def derive_hybrid_key(
    mlkem_shared_secret: bytes,
    x25519_shared_secret: bytes,
    parameter_set: str,
) -> bytes:
    """Derive the 32-byte AES-256-GCM key from the two shared secrets."""
    require_parameter_set(parameter_set)
    if len(mlkem_shared_secret) != 32:
        raise ValueError(
            f"ML-KEM shared secret must be 32 bytes, got {len(mlkem_shared_secret)}"
        )
    if len(x25519_shared_secret) != X25519_KEY_BYTES:
        raise ValueError(
            f"X25519 shared secret must be {X25519_KEY_BYTES} bytes, "
            f"got {len(x25519_shared_secret)}"
        )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_BYTES,
        salt=HYBRID_SALT,
        info=HYBRID_INFO_PREFIX + parameter_set.encode("ascii"),
    )
    return hkdf.derive(mlkem_shared_secret + x25519_shared_secret)


def generate_recipient_keys(parameter_set: str) -> RecipientKeys:
    """Generate the recipient's ML-KEM and X25519 key pairs."""
    require_parameter_set(parameter_set)
    mlkem_keys = keygen(parameter_set)
    x25519_private = X25519PrivateKey.generate()
    x25519_public = x25519_private.public_key()
    return RecipientKeys(
        parameter_set=parameter_set,
        mlkem_encapsulation_key=mlkem_keys.encapsulation_key,
        mlkem_decapsulation_key=mlkem_keys.decapsulation_key,
        x25519_public_key=_x25519_public_bytes(x25519_public),
        x25519_private_key=_x25519_private_bytes(x25519_private),
    )


def encrypt(
    recipient: RecipientKeys,
    plaintext: bytes,
    *,
    associated_data: bytes = b"",
) -> Envelope:
    """Encapsulate, agree on X25519, derive an AES key, and encrypt ``plaintext``."""
    require_parameter_set(recipient.parameter_set)
    encapsulated = encaps(recipient.parameter_set, recipient.mlkem_encapsulation_key)
    ephemeral_private = X25519PrivateKey.generate()
    peer = X25519PublicKey.from_public_bytes(recipient.x25519_public_key)
    x25519_shared = ephemeral_private.exchange(peer)
    aes_key = derive_hybrid_key(
        encapsulated.shared_secret,
        x25519_shared,
        recipient.parameter_set,
    )
    nonce = os.urandom(GCM_NONCE_BYTES)
    aes_ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        plaintext,
        _aad(recipient.parameter_set, associated_data),
    )
    return Envelope(
        parameter_set=recipient.parameter_set,
        mlkem_ciphertext=encapsulated.ciphertext,
        ephemeral_x25519_public_key=_x25519_public_bytes(ephemeral_private.public_key()),
        nonce=nonce,
        aes_ciphertext=aes_ciphertext,
    )


def decrypt(
    recipient: RecipientKeys,
    envelope: Envelope,
    *,
    associated_data: bytes = b"",
) -> bytes:
    """Recover the plaintext. Raises ``InvalidTag`` if authentication fails.

    A modified ML-KEM ciphertext of the correct length is implicitly rejected
    by ML-KEM and yields a different shared secret. HKDF then produces a
    different AES key, and AES-GCM raises ``InvalidTag``. A modified GCM
    ciphertext or tag fails the same way. A wrong-length ML-KEM ciphertext
    raises ``ValueError`` from the length check in ``decaps``.
    """
    if envelope.parameter_set != recipient.parameter_set:
        raise ValueError(
            f"envelope parameter set {envelope.parameter_set!r} does not match "
            f"recipient parameter set {recipient.parameter_set!r}"
        )
    mlkem_shared = decaps(
        recipient.parameter_set,
        recipient.mlkem_decapsulation_key,
        envelope.mlkem_ciphertext,
    )
    private = X25519PrivateKey.from_private_bytes(recipient.x25519_private_key)
    peer = X25519PublicKey.from_public_bytes(envelope.ephemeral_x25519_public_key)
    x25519_shared = private.exchange(peer)
    aes_key = derive_hybrid_key(mlkem_shared, x25519_shared, recipient.parameter_set)
    return AESGCM(aes_key).decrypt(
        envelope.nonce,
        envelope.aes_ciphertext,
        _aad(recipient.parameter_set, associated_data),
    )


def encode_envelope(envelope: Envelope) -> bytes:
    """Encode an envelope as a length-checked byte string.

    Layout, big-endian:

    - 4 bytes magic ``MLHY``
    - 1 byte version (1)
    - 1 byte parameter-set index
    - ML-KEM ciphertext (length fixed by the parameter set)
    - 32-byte ephemeral X25519 public key
    - 12-byte nonce
    - 4-byte AES ciphertext length
    - AES-GCM ciphertext and tag
    """
    published = require_parameter_set(envelope.parameter_set)
    if len(envelope.mlkem_ciphertext) != published.ciphertext:
        raise ValueError("ML-KEM ciphertext length does not match the parameter set")
    if len(envelope.ephemeral_x25519_public_key) != X25519_KEY_BYTES:
        raise ValueError("ephemeral X25519 public key must be 32 bytes")
    if len(envelope.nonce) != GCM_NONCE_BYTES:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    if len(envelope.aes_ciphertext) < 16:
        raise ValueError("AES-GCM ciphertext is shorter than the authentication tag")
    index = _PARAM_TO_INDEX[envelope.parameter_set]
    return b"".join(
        (
            ENVELOPE_MAGIC,
            bytes((ENVELOPE_VERSION, index)),
            envelope.mlkem_ciphertext,
            envelope.ephemeral_x25519_public_key,
            envelope.nonce,
            len(envelope.aes_ciphertext).to_bytes(4, "big"),
            envelope.aes_ciphertext,
        )
    )


def decode_envelope(blob: bytes) -> Envelope:
    """Decode a blob produced by ``encode_envelope``."""
    if len(blob) < 6 or blob[:4] != ENVELOPE_MAGIC:
        raise ValueError("not an mlkem-demo hybrid envelope")
    if blob[4] != ENVELOPE_VERSION:
        raise ValueError(f"unsupported envelope version {blob[4]}")
    try:
        parameter_set = _INDEX_TO_PARAM[blob[5]]
    except KeyError:
        raise ValueError(f"unknown parameter-set index {blob[5]}") from None
    published = require_parameter_set(parameter_set)
    cursor = 6
    ct_end = cursor + published.ciphertext
    pk_end = ct_end + X25519_KEY_BYTES
    nonce_end = pk_end + GCM_NONCE_BYTES
    length_end = nonce_end + 4
    if len(blob) < length_end:
        raise ValueError("hybrid envelope is truncated")
    aes_len = int.from_bytes(blob[nonce_end:length_end], "big")
    aes_end = length_end + aes_len
    if aes_len < 16 or len(blob) != aes_end:
        raise ValueError("hybrid envelope AES ciphertext length does not match the blob")
    return Envelope(
        parameter_set=parameter_set,
        mlkem_ciphertext=blob[cursor:ct_end],
        ephemeral_x25519_public_key=blob[ct_end:pk_end],
        nonce=blob[pk_end:nonce_end],
        aes_ciphertext=blob[length_end:aes_end],
    )


def _aad(parameter_set: str, associated_data: bytes) -> bytes:
    return b"mlkem-demo/hybrid-v1\x00" + parameter_set.encode("ascii") + b"\x00" + associated_data


def _x25519_public_bytes(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _x25519_private_bytes(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
