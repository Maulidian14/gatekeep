"""Tests for the pure-stdlib EVM signing module (gatekeep.evm).

Keccak-256 digests, RLP encodings, the secp256k1 generator point and
the canonical EIP-155 signed-transaction vector are all published
test vectors — if any of them fails, the implementation is wrong.
No network, no keys on disk.
"""

from __future__ import annotations

from gatekeep.evm import (
    _G,
    _N,
    _scalar_mul,
    keccak_256,
    parse_private_key,
    private_key_to_address,
    public_key_bytes,
    recover_public_key,
    rlp_encode,
    sign_hash,
    sign_legacy_tx,
)

# ---------------------------------------------------------------------------
# Keccak-256 — published digests
# ---------------------------------------------------------------------------

def test_keccak_empty():
    assert keccak_256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )


def test_keccak_abc():
    assert keccak_256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )


def test_keccak_hello_world():
    assert keccak_256(b"hello world").hex() == (
        "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad"
    )


def test_keccak_is_not_fips_sha3():
    import hashlib

    # FIPS SHA-3 of "" is a different digest; Keccak-256 must not match it.
    assert hashlib.sha3_256(b"").hexdigest() != keccak_256(b"").hex()


# ---------------------------------------------------------------------------
# RLP — published encodings
# ---------------------------------------------------------------------------

def test_rlp_string_and_list():
    assert rlp_encode(b"dog") == bytes.fromhex("83646f67")
    assert rlp_encode([b"cat", b"dog"]) == bytes.fromhex("c88363617483646f67")


def test_rlp_int_zero_and_1024():
    assert rlp_encode(0) == b"\x80"
    assert rlp_encode(1024) == bytes.fromhex("820400")


def test_rlp_empty_list_and_long_string():
    assert rlp_encode([]) == b"\xc0"
    assert rlp_encode(b"a" * 60)[:2] == bytes([0xb8, 60])


# ---------------------------------------------------------------------------
# secp256k1 — generator point, address of private key 1
# ---------------------------------------------------------------------------

def test_scalar_mul_generator_is_known_point():
    x, y = _scalar_mul(1)
    assert (x, y) == _G


def test_private_key_1_address():
    # Well-known: address of private key 1 (compared case-insensitively:
    # this module returns lowercase hex, not EIP-55 checksummed case).
    assert private_key_to_address(1).lower() == (
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    )


def test_public_key_bytes_key_1():
    pub = public_key_bytes(1)
    assert pub.hex() == (
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    )


# ---------------------------------------------------------------------------
# ECDSA — sign/verify round-trip + public-key recovery
# ---------------------------------------------------------------------------

def test_sign_hash_recovers_signer():
    priv = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
    msg_hash = keccak_256(b"gatekeep hedera bounty test")
    r, s, recid = sign_hash(msg_hash, priv)
    assert 1 <= r < _N
    assert 1 <= s <= _N // 2  # low-S
    recovered = recover_public_key(msg_hash, r, s, recid)
    assert recovered == _scalar_mul(priv)


def test_sign_hash_deterministic():
    priv = 42
    msg_hash = keccak_256(b"same input")
    assert sign_hash(msg_hash, priv) == sign_hash(msg_hash, priv)


def test_sign_hash_bad_length_raises():
    import pytest

    with pytest.raises(ValueError):
        sign_hash(b"too short", 1)


# ---------------------------------------------------------------------------
# EIP-155 — canonical signed-transaction vector (ethereumjs-tx test)
# ---------------------------------------------------------------------------

def test_sign_legacy_tx_canonical_vector():
    # Private key 0x4646...46, nonce 9, 20 gwei, 21000 gas, to 0x3535...,
    # value 1 ether, chain id 1. The raw transaction below is the
    # published EIP-155 vector (https://eips.ethereum.org/EIPS/eip-155,
    # "Example") — it must reproduce byte-for-byte, including the
    # signing hash 0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53.
    priv = parse_private_key("46" * 32)
    tx = {
        "nonce": 9,
        "gas_price": 20_000_000_000,
        "gas_limit": 21000,
        "to": bytes.fromhex("35" * 20),
        "value": 10 ** 18,
        "data": b"",
        "chain_id": 1,
    }
    raw, tx_hash = sign_legacy_tx(tx, priv)
    assert raw.hex() == (
        "f86c098504a817c800825208943535353535353535353535353535353535353535"
        "880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c"
        "71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3d"
        "c64214b297fb1966a3b6d83"
    )
    assert tx_hash == keccak_256(raw)
    # The signer of the vector is 0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f.
    assert private_key_to_address(priv).lower() == (
        "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
    )


def test_sign_legacy_tx_hedera_testnet_shape():
    # Shape check for a Hedera testnet bounty: chain id 296, value in
    # weibar (0.1 HBAR = 1e17 weibar), 21000 gas, 20-byte `to`.
    priv = parse_private_key("11" * 32)
    tx = {
        "nonce": 7,
        "gas_price": 1_000_000_000_000,
        "gas_limit": 21000,
        "to": bytes.fromhex("00" * 19 + "b2"),
        "value": 10 ** 17,
        "data": b"",
        "chain_id": 296,
    }
    raw, tx_hash = sign_legacy_tx(tx, priv)
    assert len(raw) > 0
    assert len(tx_hash) == 32
    # v = 296*2 + 35 + recid is 627 or 628; the signed list's 7th item.
    assert raw[0] in (0xF8, 0xF9)  # RLP list prefix for this size


# ---------------------------------------------------------------------------
# parse_private_key
# ---------------------------------------------------------------------------

def test_parse_private_key_raw_hex():
    assert parse_private_key("11" * 32) == int("11" * 32, 16)
    assert parse_private_key("0x" + "22" * 32) == int("22" * 32, 16)
    assert parse_private_key("  " + "33" * 32 + "\n") == int("33" * 32, 16)


def test_parse_private_key_der_hex():
    # DER EC private key: 30 2e 02 01 01 04 20 <32 bytes> a0 0a ...
    raw = bytes.fromhex("46" * 32)
    der = (
        bytes.fromhex("302e0201010420") + raw
        + bytes.fromhex("a00a06082a8648ce3d030107")
    )
    assert parse_private_key(der.hex()) == int("46" * 32, 16)
    assert parse_private_key("0x" + der.hex()) == int("46" * 32, 16)


def test_parse_private_key_rejects_bad_input():
    import pytest

    for bad in ("", "0x", "zz" * 32, "11" * 31, "00" * 32,
                "ff" * 32, "short"):
        with pytest.raises(ValueError):
            parse_private_key(bad)
