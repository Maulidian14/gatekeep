"""Pure-stdlib EVM signing for GATEKEEP (Agentic Markets, Modul 2).

Hedera testnet payments go through the public Hiero JSON-RPC relay
(``https://testnet.hashio.io/api``, chain id 296) as ordinary EIP-155
legacy transactions. Signing one needs three primitives that the
standard library does *not* ship:

* Keccak-256 (``hashlib.sha3_256`` is FIPS SHA-3, a *different*
  padding — it must NOT be used for Ethereum hashing),
* secp256k1 ECDSA signing (RFC 6979 deterministic nonce, low-S),
* RLP encoding.

This module implements all three in pure Python so the repo keeps its
"stdlib + httpx only" rule — no new dependency for one signature.

Correctness is pinned by test vectors in ``tests/test_evm.py``:
Keccak-256 known digests, the secp256k1 generator point, RFC 6979
sign/verify round-trips, public-key recovery, and the canonical
EIP-155 signed-transaction vector (the exact raw transaction hex must
reproduce byte-for-byte).

Nothing in this module touches the network or any secret: the private
key is passed in by the caller (read from an env var at runtime) and
is never logged, printed, or stored.
"""

from __future__ import annotations

import hashlib
import hmac

# ---------------------------------------------------------------------------
# Keccak-256 (original Keccak padding 0x01 / 0x80 — NOT FIPS SHA-3)
# ---------------------------------------------------------------------------

_KECCAK_RATE = 136  # bytes (1088 bits); capacity 512 bits; output 32 bytes

_MASK64 = 0xFFFFFFFFFFFFFFFF

_ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# Rho/Pi lane order and rotation offsets (Keccak reference).
_PI_LANES = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
]
_ROT_OFFSETS = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
]


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    """The Keccak-f[1600] permutation, in place (25 lanes)."""
    for rc in _ROUND_CONSTANTS:
        # Theta
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        for x in range(5):
            d = c[(x + 4) % 5] ^ _rol(c[(x + 1) % 5], 1)
            for y in range(5):
                state[x + 5 * y] ^= d
        # Rho + Pi
        t = state[1]
        for i in range(24):
            j = _PI_LANES[i]
            state[j], t = _rol(t, _ROT_OFFSETS[i]), state[j]
        # Chi
        for y in range(5):
            row = [state[x + 5 * y] for x in range(5)]
            for x in range(5):
                state[x + 5 * y] ^= (~row[(x + 1) % 5]) & row[(x + 2) % 5]
        # Iota
        state[0] ^= rc


def keccak_256(data: bytes) -> bytes:
    """Keccak-256 digest of ``data`` (32 bytes)."""
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % _KECCAK_RATE != _KECCAK_RATE - 1:
        padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), _KECCAK_RATE):
        block = padded[off:off + _KECCAK_RATE]
        for i in range(_KECCAK_RATE // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f1600(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


# ---------------------------------------------------------------------------
# RLP encoding (only what a legacy transaction needs)
# ---------------------------------------------------------------------------

def _encode_length(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    bl = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(bl)]) + bl


def rlp_encode(item) -> bytes:
    """RLP-encode ``bytes`` / ``int`` / ``list`` (recursive)."""
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _encode_length(len(item), 0x80) + item
    if isinstance(item, int):
        if item == 0:
            return b"\x80"
        return rlp_encode(item.to_bytes((item.bit_length() + 7) // 8, "big"))
    if isinstance(item, list):
        payload = b"".join(rlp_encode(x) for x in item)
        return _encode_length(len(payload), 0xC0) + payload
    raise TypeError(f"rlp_encode: unsupported type {type(item)!r}")


# ---------------------------------------------------------------------------
# secp256k1 (curve parameters, point math, RFC 6979 signing, recovery)
# ---------------------------------------------------------------------------

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mul(k: int, point=_G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def public_key_bytes(priv: int) -> bytes:
    """Uncompressed public key (65 bytes: 0x04 || x || y)."""
    x, y = _scalar_mul(priv)
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def private_key_to_address(priv: int) -> str:
    """EVM address (``0x`` + 40 hex) for a private key."""
    digest = keccak_256(public_key_bytes(priv)[1:])
    return "0x" + digest[-20:].hex()


def _rfc6979_nonce(priv: int, msg_hash: bytes) -> int:
    """Deterministic nonce k per RFC 6979 (HMAC-SHA256)."""
    bx = priv.to_bytes(32, "big") + msg_hash
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + bx, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_hash(msg_hash: bytes, priv: int) -> tuple[int, int, int]:
    """ECDSA-sign a 32-byte hash. Returns ``(r, s, recovery_id)``.

    Low-S normalised (``s <= N/2``); the recovery id flips when ``s``
    is flipped, so ``recover_public_key`` still lands on the signer.
    """
    if len(msg_hash) != 32:
        raise ValueError("msg_hash must be 32 bytes")
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_nonce(priv, msg_hash)
    r_point = _scalar_mul(k)
    r = r_point[0] % _N
    if r == 0:
        raise ValueError("RFC 6979 nonce produced r == 0")
    k_inv = pow(k, -1, _N)
    s = (k_inv * (z + r * priv)) % _N
    recid = r_point[1] & 1
    if s > _N // 2:
        s = _N - s
        recid ^= 1
    return r, s, recid


def recover_public_key(msg_hash: bytes, r: int, s: int,
                       recovery_id: int) -> tuple[int, int]:
    """Recover the signer's public-key point from a signature."""
    if not (0 <= recovery_id <= 1):
        raise ValueError("recovery_id must be 0 or 1")
    z = int.from_bytes(msg_hash, "big")
    x = r
    # y^2 = x^3 + 7 (mod p); pick the root with the requested parity.
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y & 1) != recovery_id:
        y = _P - y
    r_point = (x, y)
    r_inv = pow(r, -1, _N)
    s_r = _scalar_mul(s * r_inv % _N, r_point)
    z_r = _scalar_mul((-z * r_inv) % _N)
    return _point_add(s_r, z_r)


# ---------------------------------------------------------------------------
# EIP-155 legacy transaction signing
# ---------------------------------------------------------------------------

def sign_legacy_tx(tx: dict, priv: int) -> tuple[bytes, bytes]:
    """Sign a legacy (type-0) EIP-155 transaction.

    ``tx`` keys: ``nonce``, ``gas_price``, ``gas_limit``, ``to`` (20 raw
    bytes), ``value`` (int, wei), ``data`` (bytes), ``chain_id``.

    Returns ``(raw_tx_bytes, tx_hash_bytes)`` where the hash is the
    Keccak-256 of the signed RLP — the transaction hash the relay and
    HashScan show.
    """
    chain_id = int(tx["chain_id"])
    unsigned = [
        int(tx["nonce"]),
        int(tx["gas_price"]),
        int(tx["gas_limit"]),
        bytes(tx["to"]),
        int(tx["value"]),
        bytes(tx["data"]),
        chain_id,
        b"",
        b"",
    ]
    msg_hash = keccak_256(rlp_encode(unsigned))
    r, s, recid = sign_hash(msg_hash, priv)
    v = chain_id * 2 + 35 + recid
    signed = [
        int(tx["nonce"]),
        int(tx["gas_price"]),
        int(tx["gas_limit"]),
        bytes(tx["to"]),
        int(tx["value"]),
        bytes(tx["data"]),
        v,
        r,
        s,
    ]
    raw = rlp_encode(signed)
    return raw, keccak_256(raw)


def parse_private_key(raw: str) -> int:
    """Parse an ECDSA private key from env-var text.

    Accepted forms (key never leaves the caller's memory):

    * raw 32-byte hex, with or without a ``0x`` prefix;
    * DER-encoded EC private key hex (what the Hedera Portal exports),
      i.e. ``302e0201010420<32 bytes>...`` — the 32-byte OCTET STRING
      is extracted by scanning for the ``04 20`` marker.

    Raises ``ValueError`` on anything else. The returned int is always
    ``1 <= key < N``.
    """
    text = (raw or "").strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text:
        raise ValueError("empty private key")
    try:
        blob = bytes.fromhex(text)
    except ValueError:
        raise ValueError("private key is not valid hex") from None
    key_bytes: bytes | None = None
    if len(blob) == 32:
        key_bytes = blob
    elif blob[:1] == b"\x30":  # DER SEQUENCE — scan for OCTET STRING 04 20
        marker = b"\x04\x20"
        idx = blob.find(marker)
        if idx != -1 and idx + 2 + 32 <= len(blob):
            key_bytes = blob[idx + 2:idx + 2 + 32]
    if key_bytes is None:
        raise ValueError(
            "private key must be 32-byte hex or DER-encoded EC key hex"
        )
    key = int.from_bytes(key_bytes, "big")
    if not 1 <= key < _N:
        raise ValueError("private key out of range for secp256k1")
    return key
