SIL7159 Assignment 3: Ascon-AEAD128 with Diffie-Hellman key exchange (Python)

REQUIREMENTS
Python 3.8 or newer. Nothing to install and nothing to build: only the Python
standard library is used (hashlib for SHA-256, secrets for randomness, re/os/sys).
Linux or macOS. Run everything from inside the folder.

    chmod +x ascon dhdemo tests.py      (once; or prefix commands with python3)

FILES
ascon_core.py   permutation, round constants, S-box, linear layer, padding, AEAD enc/dec (own code)
ascon           command-line tool for encryption and decryption
dhdemo          Diffie-Hellman + Ascon demonstration
tests.py        self-checks (run: python3 tests.py)

SELF-CHECKS
python3 tests.py checks: p[12] against the published Ascon-XOF128 constant, all 32
S-box entries of Table 6, padding for n = 0..15, the first official Ascon-AEAD128
vector, round trips for AD and PT lengths 0..40, rejection of tampered tag/CT/AD,
SHA-256("abc"), and that the MODP-14 prime is 2048 bits, prime, and a safe prime.

./ascon
    ./ascon enc --key <hex> --nonce <hex> --ad <hex> --pt <hex>
        prints ciphertext hex, then tag hex (one per line), exit 0
    ./ascon dec --key <hex> --nonce <hex> --ad <hex> --ct <hex> --tag <hex>
        prints plaintext hex, exit 0; or prints FAIL and exits 1 (no plaintext)

Key and nonce (and tag for dec) must be exactly 16 bytes. --ad, --pt and --ct may
be empty strings or omitted (treated as empty). Pass - as a value to read that one
value from standard input. Any usage error, bad length or malformed hex prints a
message on standard error and exits 2. Without the executable bit use:
python3 ascon enc ...

Example:
    ./ascon enc --key 000102030405060708090a0b0c0d0e0f \
                --nonce 101112131415161718191a1b1c1d1e1f --ad "" --pt ""
    (second output line is 4f9c278211bec9316bf68f46ee8b2ec6, the official vector)

./dhdemo
    ./dhdemo --message <text> [--a <int>] [--b <int>] [--nonce <hex>] [--ad <hex>]

--a and --b are decimal and must lie in [2, p-2] (else exit 2); random if absent.
--nonce is 16 bytes of hex; random if absent. --ad is optional hex associated data;
if absent a fixed non-empty string is used (allowed by the assignment clarification).
It prints exactly 13 lines: A, B, S_FP_ALICE, S_FP_BOB, K_FP_ALICE, K_FP_BOB,
NONCE, CT, TAG, PT, MATCH, TAMPER_CT, TAMPER_AD. S, Z and K are never printed.

NOTES
- Libraries (all Python standard library): hashlib.sha256 for SHA-256, secrets for
  random exponents and nonces, built-in int and pow(base, exp, mod) for big-integer
  modular exponentiation. No Ascon library or reference implementation is used.
- The DH prime is the RFC 3526 group 14 prime with g = 2; K = first 16 bytes of
  SHA-256 of the 256-byte big-endian shared secret.
- pow() is not constant-time; this is a demonstration, not a hardened implementation.
- Only the NIST SP 800-232 specification was used for Ascon.
