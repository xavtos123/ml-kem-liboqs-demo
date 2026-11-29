# ml-kem-liboqs-demo

Educational demonstration of ML-KEM key encapsulation, the mechanism specified in NIST FIPS 203, using the Open Quantum Safe C library [liboqs](https://github.com/open-quantum-safe/liboqs) through the [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) bindings.

The program generates a key pair, encapsulates a shared secret to the encapsulation key, and decapsulates it with the decapsulation key. It does this for ML-KEM-512, ML-KEM-768, and ML-KEM-1024, and checks that both sides hold the same shared secret. A second example combines that shared secret with an X25519 shared secret through HKDF-SHA-256 and uses the result as an AES-256-GCM key. A benchmark prints key, ciphertext, and shared-secret sizes and the time of each operation on the machine where it is run.

This repository calls liboqs. It does not reimplement ML-KEM. Xavier Frederick maintains it as a portfolio demonstration of post-quantum key establishment for readers who review space and aerospace cybersecurity work. It does not implement quantum key distribution.

The sizes, timings, and test count below are copied from commands run in this checkout. Each block is the stdout of the command above it.

## Install

Build dependencies on Debian or Ubuntu:

```bash
sudo apt-get install -y build-essential cmake ninja-build libssl-dev git python3 python3-venv
```

`scripts/build-liboqs.sh` clones liboqs tag `0.16.0` and stops if that tag is not commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`. The CMake build is Release, shared, library-only, and limited to `KEM_ml_kem_512`, `KEM_ml_kem_768`, and `KEM_ml_kem_1024`. The script used for the measurements below ended with:

```text
Installed liboqs 0.16.0 (5a1a854b0dc9f2141bdc771c555ee60c37950183) to /workspace/.local/liboqs
```

That line is from `./scripts/build-liboqs.sh /workspace/.local/liboqs`.

Then, from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
./scripts/build-liboqs.sh
export OQS_INSTALL_PATH="$PWD/.local/liboqs"
export LD_LIBRARY_PATH="$OQS_INSTALL_PATH/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PYOQS_VERSION=0.16.0
pip install -e ".[dev]"
```

`PYOQS_VERSION` tells liboqs-python which liboqs release to build if it cannot find one. With `OQS_INSTALL_PATH` set, it loads the library the script installed. Python dependencies are pinned in `pyproject.toml`: `liboqs-python==0.16.0.2`, `cryptography==50.0.2`, and, for tests, `pytest==8.4.2`.

The same build script is what `Dockerfile` and `.github/workflows/ci.yml` run. The image is `ubuntu:24.04`. CI uses `ubuntu-24.04` and Python 3.12. After a local image build, `docker run --rm mlkem-demo` runs pytest, and `docker run --rm mlkem-demo mlkem-demo info` runs the CLI. This checkout was not built in Docker; the measurements below used the script directly.

On import, liboqs-python 0.16.0.2 writes `liboqs-python faulthandler is disabled` to stdout. That line is the binding's own log message. It is left in the transcripts below.

## Usage

The commands in this section were run with:

```bash
export OQS_INSTALL_PATH=/workspace/.local/liboqs
export LD_LIBRARY_PATH=/workspace/.local/liboqs/lib
export PYOQS_VERSION=0.16.0
```

The displayed interpreter is `/workspace/.venv/bin/python`.

### Versions and FIPS 203 sizes

```bash
/workspace/.venv/bin/python -m mlkem_demo info
```

```text
liboqs-python faulthandler is disabled
mlkem_demo: 0.1.0
recorded_at_utc: 2026-11-29T01:45:21Z
hostname: cursor
platform: Linux-6.12.113+-x86_64-with-glibc2.39
machine: x86_64
cpu: Intel(R) Xeon(R) Processor
logical_cpus: 4
cc: Ubuntu clang version 18.1.3 (1ubuntu1)
python: 3.12.3
liboqs: 0.16.0
liboqs_python: 0.16.0.2
cryptography: 50.0.2
oqs_install_path: /workspace/.local/liboqs
fips_203_table_3_bytes:
  ML-KEM-512:
    encapsulation_key: 800
    decapsulation_key: 1632
    ciphertext: 768
    shared_secret: 32
    nist_category: 1
    liboqs_encapsulation_key: 800
    liboqs_decapsulation_key: 1632
    liboqs_ciphertext: 768
    liboqs_shared_secret: 32
    liboqs_claimed_nist_level: 1
    liboqs_alg_version: FIPS203
    lengths_match_fips_203_table_3: true
  ML-KEM-768:
    encapsulation_key: 1184
    decapsulation_key: 2400
    ciphertext: 1088
    shared_secret: 32
    nist_category: 3
    liboqs_encapsulation_key: 1184
    liboqs_decapsulation_key: 2400
    liboqs_ciphertext: 1088
    liboqs_shared_secret: 32
    liboqs_claimed_nist_level: 3
    liboqs_alg_version: FIPS203
    lengths_match_fips_203_table_3: true
  ML-KEM-1024:
    encapsulation_key: 1568
    decapsulation_key: 3168
    ciphertext: 1568
    shared_secret: 32
    nist_category: 5
    liboqs_encapsulation_key: 1568
    liboqs_decapsulation_key: 3168
    liboqs_ciphertext: 1568
    liboqs_shared_secret: 32
    liboqs_claimed_nist_level: 5
    liboqs_alg_version: FIPS203
    lengths_match_fips_203_table_3: true
```

`encapsulation_key`, `decapsulation_key`, `ciphertext`, `shared_secret`, and `nist_category` are the values transcribed in `mlkem_demo/fips203.py` from FIPS 203 Table 3 and Section 8. The `liboqs_*` lines are what this build of liboqs reported. `liboqs_alg_version: FIPS203` is liboqs's algorithm version string. It is not a statement that this repository is a validated module. NIST security categories are NIST's assignments for the parameter sets, not a measurement made here.

### One local round trip

```bash
/workspace/.venv/bin/python -m mlkem_demo kem --parameter-set ML-KEM-512
```

```text
liboqs-python faulthandler is disabled
liboqs: 0.16.0
liboqs_python: 0.16.0.2
parameter_set: ML-KEM-512
encapsulation_key_bytes: 800
decapsulation_key_bytes: 1632
ciphertext_bytes: 768
shared_secret_bytes: 32
receiver_shared_secret_bytes: 32
shared_secrets_equal: true
```

```bash
/workspace/.venv/bin/python -m mlkem_demo kem --parameter-set ML-KEM-768
```

```text
liboqs-python faulthandler is disabled
liboqs: 0.16.0
liboqs_python: 0.16.0.2
parameter_set: ML-KEM-768
encapsulation_key_bytes: 1184
decapsulation_key_bytes: 2400
ciphertext_bytes: 1088
shared_secret_bytes: 32
receiver_shared_secret_bytes: 32
shared_secrets_equal: true
```

```bash
/workspace/.venv/bin/python -m mlkem_demo kem --parameter-set ML-KEM-1024
```

```text
liboqs-python faulthandler is disabled
liboqs: 0.16.0
liboqs_python: 0.16.0.2
parameter_set: ML-KEM-1024
encapsulation_key_bytes: 1568
decapsulation_key_bytes: 3168
ciphertext_bytes: 1568
shared_secret_bytes: 32
receiver_shared_secret_bytes: 32
shared_secrets_equal: true
```

`shared_secrets_equal` uses `hmac.compare_digest`. The CLI prints lengths and that boolean. It does not print key material.

### Hybrid encryption

```bash
/workspace/.venv/bin/python -m mlkem_demo hybrid --parameter-set ML-KEM-768 --message "hybrid demonstration message"
```

```text
liboqs-python faulthandler is disabled
liboqs: 0.16.0
liboqs_python: 0.16.0.2
parameter_set: ML-KEM-768
plaintext_bytes: 28
mlkem_ciphertext_bytes: 1088
ephemeral_x25519_public_key_bytes: 32
nonce_bytes: 12
aes_gcm_ciphertext_and_tag_bytes: 44
envelope_bytes: 1186
round_trip_equal: true
```

The message is encrypted and decrypted in this process. `round_trip_equal: true` means the opened plaintext matched the input bytes.

### Benchmark

```bash
/workspace/.venv/bin/python -m mlkem_demo bench --iterations 100 --warmup 10
```

```text
liboqs-python faulthandler is disabled
environment:
  mlkem_demo: 0.1.0
  recorded_at_utc: 2026-11-29T01:45:22Z
  hostname: cursor
  platform: Linux-6.12.113+-x86_64-with-glibc2.39
  machine: x86_64
  cpu: Intel(R) Xeon(R) Processor
  logical_cpus: 4
  cc: Ubuntu clang version 18.1.3 (1ubuntu1)
  python: 3.12.3
  liboqs: 0.16.0
  liboqs_python: 0.16.0.2
  cryptography: 50.0.2
  oqs_install_path: /workspace/.local/liboqs
iterations: 100
warmup: 10
timer: time.perf_counter around one liboqs-python call; KeyEncapsulation construction is not included
note: single process; median and minimum of the samples below; includes CPython and liboqs-python overhead
ML-KEM-512
  encapsulation_key_bytes: 800
  decapsulation_key_bytes: 1632
  ciphertext_bytes: 768
  shared_secret_bytes: 32
  keygen_median_us: 5.75
  keygen_min_us: 5.61
  encaps_median_us: 7.15
  encaps_min_us: 6.96
  decaps_median_us: 7.29
  decaps_min_us: 7.11
ML-KEM-768
  encapsulation_key_bytes: 1184
  decapsulation_key_bytes: 2400
  ciphertext_bytes: 1088
  shared_secret_bytes: 32
  keygen_median_us: 8.53
  keygen_min_us: 8.30
  encaps_median_us: 9.57
  encaps_min_us: 9.42
  decaps_median_us: 10.23
  decaps_min_us: 10.07
ML-KEM-1024
  encapsulation_key_bytes: 1568
  decapsulation_key_bytes: 3168
  ciphertext_bytes: 1568
  shared_secret_bytes: 32
  keygen_median_us: 10.61
  keygen_min_us: 10.43
  encaps_median_us: 12.11
  encaps_min_us: 11.89
  decaps_median_us: 13.75
  decaps_min_us: 13.29
```

Times are microseconds for one liboqs-python call. Warmup calls are discarded. Another machine, another compiler, or another load will produce different times. The CPU string is what `/proc/cpuinfo` reported on this host (`Intel(R) Xeon(R) Processor`), which is a generic hypervisor model name rather than a specific SKU. These figures are not a comparison against other ML-KEM implementations, and they are not a C-only cycle count.

### Tests

```bash
/workspace/.venv/bin/python -m pytest --override-ini="addopts=" -q
```

```text
.......................................................                  [100%]
55 passed in 0.93s
```

The suite covers:

- a keygen, encaps, and decaps round trip for each parameter set, with equal shared secrets
- two encapsulations to the same key producing different ciphertexts and shared secrets
- a ciphertext of the correct length with one byte changed: decapsulation returns a different shared secret, and repeating decapsulation on that same ciphertext returns the same value (the observable behavior of FIPS 203 implicit rejection)
- a ciphertext of the wrong length raising `ValueError`
- AES-256-GCM failing with `InvalidTag` when the tag or the ciphertext body is changed
- a modified ML-KEM ciphertext inside the hybrid envelope failing AES-GCM, because implicit rejection changes the derived key
- associated-data mismatch and a swapped X25519 key failing AES-GCM
- liboqs lengths and generated buffer lengths matching the FIPS 203 Table 3 literals in `tests/test_sizes.py`
- the benchmark report carrying an environment label and those same sizes

## Architecture

`mlkem_demo/fips203.py` holds the transcribed Table 3 lengths and the Section 8 category numbers. It does not import liboqs. `mlkem_demo/kem.py` calls `oqs.KeyEncapsulation` for key generation, encapsulation, and decapsulation, and refuses a buffer whose length is not the published length for that parameter set. `mlkem_demo/hybrid.py` is the hybrid example. `mlkem_demo/bench.py` times the three operations. `mlkem_demo/runtime.py` collects the version and machine lines printed with `info` and `bench`. `mlkem_demo/cli.py` is the command-line interface (`mlkem-demo` and `python -m mlkem_demo`).

Hybrid construction, as implemented in `mlkem_demo/hybrid.py`:

1. The recipient generates an ML-KEM key pair and an X25519 key pair.
2. The sender calls ML-KEM encapsulation and generates an ephemeral X25519 key. The X25519 shared secret is the ephemeral private key combined with the recipient's public key.
3. HKDF-SHA-256 derives the AES key from `ss_mlkem || ss_x25519`, with salt `mlkem-demo/hybrid-v1` and info `mlkem-demo/aes-256-gcm/` followed by the parameter-set name. The HKDF output length in the code is 32 bytes.
4. AES-256-GCM encrypts the message under a fresh 12-byte nonce. The associated data binds the parameter-set name and any caller-supplied bytes.
5. The recipient decapsulates, repeats the X25519 agreement with the ephemeral public key, derives the same AES key, and opens the ciphertext.

The envelope layout is the ASCII magic `MLHY`, a version byte, a parameter-set index, the ML-KEM ciphertext, the ephemeral X25519 public key, the nonce, a big-endian length prefix, and the AES-GCM ciphertext including its tag. For the hybrid command above, liboqs produced a 1088-byte ML-KEM ciphertext and AES-GCM produced 44 bytes, and the encoded envelope was 1186 bytes.

FIPS 203 decapsulation uses implicit rejection. A modified ciphertext of the correct length does not cause liboqs to return an error. It returns a shared secret that does not match the sender's. This demo does not inspect the rejection value inside liboqs. The tests check the observable result, and the hybrid path relies on AES-GCM to reject the message when that secret changes. A ciphertext of the wrong length is rejected with `ValueError` before decapsulation. That check is in this package and in liboqs-python 0.16.0.2.

## Scope and limitations

This is an educational demonstration.

It depends on liboqs 0.16.0 and liboqs-python 0.16.0.2. The liboqs README at that commit says:

> WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA. This library is meant to help with research and prototyping. While we make a best-effort approach to avoid security bugs, this library has not received the level of auditing and analysis that would be necessary to rely on it for high security use.

That is liboqs's statement about liboqs. It applies to this demo, which is a thin caller of that library. Nothing here is a FIPS-validated or CMVP-validated cryptographic module. Nothing here claims certification, formal verification, or a production deployment. The string `FIPS203` printed as `liboqs_alg_version` is liboqs's label for its ML-KEM implementation.

The hybrid combiner is local to this repository. It is not [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), not a TLS hybrid key exchange, and not an implementation of SP 800-56C inside a validated module. The salt and info strings keep the derived key distinct from an unlabeled hash of the two secrets. X25519, HKDF-SHA-256, and AES-256-GCM come from the `cryptography` package, version 50.0.2 in this run.

The benchmark is one single-process run. It includes CPython and liboqs-python overhead. It does not model a radio, a flight computer, constant-time behavior of the Python process, or side channels. `hmac.compare_digest` avoids a short-circuiting Python comparison of the two shared secrets. That does not make the surrounding Python process a constant-time implementation.

The liboqs build used here enables only the three ML-KEM parameter sets. Behavior of other algorithms liboqs can compile is outside this demo.

## References

- NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, FIPS 203, August 13, 2024. [https://doi.org/10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). Table 3 and Section 8 are the sources of the sizes and category numbers in `mlkem_demo/fips203.py` and `tests/test_sizes.py`.
- Open Quantum Safe, liboqs 0.16.0, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`. [https://github.com/open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs). Project overview: [https://openquantumsafe.org/](https://openquantumsafe.org/).
- Open Quantum Safe, liboqs-python 0.16.0.2. [https://github.com/open-quantum-safe/liboqs-python](https://github.com/open-quantum-safe/liboqs-python).
- pyca/cryptography 50.0.2, used for X25519, HKDF-SHA-256, and AES-256-GCM. [https://cryptography.io/](https://cryptography.io/).
