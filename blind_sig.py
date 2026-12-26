"""RSA blind signatures (Chaum 1983, RSA-FDH variant) using only the standard library.

Protocol (all arithmetic mod n, message = "<election_id>:<token>"):

    voter      h       = FDH(message)
               blinded = h * r^e mod n            (r is a secret random factor)
    registrar  s_blind = blinded^d mod n          (never sees h or the token)
    voter      s       = s_blind * r^-1 mod n     (= h^d, an ordinary RSA-FDH signature)
    anyone     s^e mod n == FDH(message)          (checked by the voting contract)

Because the registrar only ever sees `blinded`, it cannot link the signed token that
later appears on the chain back to the voter who requested the signature.
"""
import hashlib
import json
import math
import os
import secrets
from typing import Dict, List, Tuple


def _sieve(limit: int) -> List[int]:
    """List all primes up to and including `limit`."""
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i::i] = bytearray(len(flags[i * i::i]))
    return [i for i, f in enumerate(flags) if f]


_SMALL_PRIMES = _sieve(3000)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin test: False means composite, True means very likely prime."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a random probable prime of `bits` bits."""
    while True:
        # top two bits set so that p*q always has the full bit length
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = 65537) -> Dict[str, int]:
    """Generate an RSA key pair as {n, e, d}."""
    while True:
        p, q = generate_prime(bits // 2), generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        return {"n": n, "e": e, "d": pow(e, -1, phi)}


def fdh(message: bytes, n: int) -> int:
    """Full-domain hash: SHA-256 in counter mode, expanded to just under |n| bytes.

    The browser implements the identical function (static/lib.js), so both sides
    must agree byte for byte: block_i = SHA256(message || uint32_be(i)).
    """
    k = (n.bit_length() + 7) // 8
    out = b""
    counter = 0
    while len(out) < k - 1:
        out += hashlib.sha256(message + counter.to_bytes(4, "big")).digest()
        counter += 1
    return int.from_bytes(out[: k - 1], "big")


def blind(message: bytes, n: int, e: int) -> Tuple[int, int]:
    """Voter side: return (blinded_message, r). Keep r secret."""
    h = fdh(message, n)
    while True:
        r = secrets.randbelow(n - 2) + 2
        if math.gcd(r, n) == 1:
            break
    return (h * pow(r, e, n)) % n, r


def sign_blinded(blinded: int, d: int, n: int) -> int:
    """Registrar side: sign a blinded message.

    Args:
        blinded: value received from the voter.
        d: private exponent.
        n: RSA modulus.

    Returns:
        The blind signature.

    Raises:
        ValueError: if blinded is not between 1 and n.
    """
    if not (1 < blinded < n):
        raise ValueError("blinded message out of range")
    return pow(blinded, d, n)


def unblind(blind_signature: int, r: int, n: int) -> int:
    """Voter side: return the signature on the original message, using r from blind()."""
    return (blind_signature * pow(r, -1, n)) % n


def verify(message: bytes, signature: int, n: int, e: int) -> bool:
    """Anyone: check an unblinded signature."""
    if not (0 < signature < n):
        return False
    return pow(signature, e, n) == fdh(message, n)


# ---------------------------------------------------------------- key storage
def load_or_create_key(path: str, bits: int = 2048) -> Dict[str, int]:
    """Read the key file, or generate a key and save it; `bits` applies to a new key."""
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return {k: int(v, 16) for k, v in json.load(f).items()}
    key = generate_keypair(bits)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({k: format(v, "x") for k, v in key.items()}, f, indent=2)
    return key


def public_key_hex(key: Dict[str, int]) -> Dict[str, str]:
    """Return the public part of a key, n and e, in hex."""
    return {"n": format(key["n"], "x"), "e": format(key["e"], "x")}