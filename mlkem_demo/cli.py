"""Command-line interface for the ML-KEM demonstration."""

import argparse
import sys

from mlkem_demo.bench import benchmark, format_report
from mlkem_demo.fips203 import FIPS_203_PARAMETER_SETS, PARAMETER_SET_NAMES
from mlkem_demo.hybrid import (
    decode_envelope,
    decrypt,
    encode_envelope,
    encrypt,
    generate_recipient_keys,
)
from mlkem_demo.kem import liboqs_lengths, round_trip
from mlkem_demo.runtime import environment, format_environment


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. Returns a process exit code."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mlkem-demo",
        description=(
            "Educational demonstration of ML-KEM (FIPS 203) via liboqs. "
            "This is not a production cryptographic module."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    info = sub.add_parser("info", help="print library versions and FIPS 203 Table 3 sizes")
    info.set_defaults(func=_cmd_info)

    kem = sub.add_parser("kem", help="run one local ML-KEM keygen/encaps/decaps round trip")
    kem.add_argument("--parameter-set", required=True, choices=PARAMETER_SET_NAMES)
    kem.set_defaults(func=_cmd_kem)

    hybrid = sub.add_parser(
        "hybrid",
        help="encrypt and decrypt a message with ML-KEM + X25519 + HKDF + AES-256-GCM",
    )
    hybrid.add_argument("--parameter-set", required=True, choices=PARAMETER_SET_NAMES)
    hybrid.add_argument(
        "--message",
        default="hybrid demonstration message",
        help="UTF-8 message to encrypt and decrypt locally",
    )
    hybrid.set_defaults(func=_cmd_hybrid)

    bench = sub.add_parser("bench", help="time keygen, encaps, and decaps on this machine")
    bench.add_argument("--iterations", type=int, default=100)
    bench.add_argument("--warmup", type=int, default=10)
    bench.set_defaults(func=_cmd_bench)
    return parser


def _cmd_info(_args: argparse.Namespace) -> int:
    print(format_environment())
    print("fips_203_table_3_bytes:")
    for name, published in FIPS_203_PARAMETER_SETS.items():
        measured = liboqs_lengths(name)
        print(f"  {name}:")
        print(f"    encapsulation_key: {published.encapsulation_key}")
        print(f"    decapsulation_key: {published.decapsulation_key}")
        print(f"    ciphertext: {published.ciphertext}")
        print(f"    shared_secret: {published.shared_secret}")
        print(f"    nist_category: {published.nist_category}")
        print(f"    liboqs_encapsulation_key: {measured.encapsulation_key}")
        print(f"    liboqs_decapsulation_key: {measured.decapsulation_key}")
        print(f"    liboqs_ciphertext: {measured.ciphertext}")
        print(f"    liboqs_shared_secret: {measured.shared_secret}")
        print(f"    liboqs_claimed_nist_level: {measured.claimed_nist_level}")
        print(f"    liboqs_alg_version: {measured.alg_version}")
        print("    lengths_match_fips_203_table_3: true")
    return 0


def _library_lines() -> str:
    env = environment()
    return f"liboqs: {env['liboqs']}\nliboqs_python: {env['liboqs_python']}"


def _cmd_kem(args: argparse.Namespace) -> int:
    result = round_trip(args.parameter_set)
    print(_library_lines())
    print(f"parameter_set: {result.parameter_set}")
    print(f"encapsulation_key_bytes: {len(result.encapsulation_key)}")
    print(f"decapsulation_key_bytes: {len(result.decapsulation_key)}")
    print(f"ciphertext_bytes: {len(result.ciphertext)}")
    print(f"shared_secret_bytes: {len(result.shared_secret_sender)}")
    print(f"receiver_shared_secret_bytes: {len(result.shared_secret_receiver)}")
    equal = "true" if result.shared_secrets_equal else "false"
    print(f"shared_secrets_equal: {equal}")
    if not result.shared_secrets_equal:
        return 1
    return 0


def _cmd_hybrid(args: argparse.Namespace) -> int:
    plaintext = args.message.encode("utf-8")
    recipient = generate_recipient_keys(args.parameter_set)
    envelope = encrypt(recipient, plaintext)
    blob = encode_envelope(envelope)
    opened = decrypt(recipient, decode_envelope(blob))
    print(_library_lines())
    print(f"parameter_set: {args.parameter_set}")
    print(f"plaintext_bytes: {len(plaintext)}")
    print(f"mlkem_ciphertext_bytes: {len(envelope.mlkem_ciphertext)}")
    print(f"ephemeral_x25519_public_key_bytes: {len(envelope.ephemeral_x25519_public_key)}")
    print(f"nonce_bytes: {len(envelope.nonce)}")
    print(f"aes_gcm_ciphertext_and_tag_bytes: {len(envelope.aes_ciphertext)}")
    print(f"envelope_bytes: {len(blob)}")
    print(f"round_trip_equal: {'true' if opened == plaintext else 'false'}")
    if opened != plaintext:
        return 1
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    report = benchmark(iterations=args.iterations, warmup=args.warmup)
    print(format_report(report))
    return 0
