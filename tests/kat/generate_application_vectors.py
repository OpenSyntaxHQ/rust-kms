#!/usr/bin/env python3
"""Reproduce the application fixtures with pyca/cryptography 46.0.5 and OpenSSL 3.5.5."""

import hashlib
import hmac
import json
import struct
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

ROOT = Path(__file__).resolve().parent
PLAINTEXT = b"rust-kms independent fixture"
CONTEXT = {"tenant": "fixture", "purpose": "wire/\u00b5"}
PSK = bytes(range(32))
PSK_ID = b"fixture-psk"
EXPORT_CONTEXT = b"fixture-export"
KEY_UUID = UUID("ac797851-70e0-4efd-9fe4-55b138b60e9b")
KEY_VERSION = 0x01020304
SUITES = [
    (0x0041, 86, "fips203-2024", None),
    (0x0042, 96, "fips203-2024", None),
    (0x0050, 86, "fips203-p256-hkdf384-v1", ec.SECP256R1()),
    (0x0051, 96, "fips203-p384-hkdf384-v1", ec.SECP384R1()),
    (0x0052, 86, "fips203-x25519-hkdf384-v1", "X25519"),
]


def prefixed(value, length_format):
    return struct.pack(length_format, len(value)) + value


def ec_point(key):
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def hybrid_agreement(curve):
    if curve == "X25519":
        secret = bytes(range(1, 33))
        recipient = x25519.X25519PrivateKey.from_private_bytes(secret)
        sender = x25519.X25519PrivateKey.from_private_bytes(bytes(range(33, 65)))
        return (
            secret,
            recipient.public_key().public_bytes_raw(),
            sender.public_key().public_bytes_raw(),
            sender.exchange(recipient.public_key()),
        )
    recipient = ec.derive_private_key(7, curve)
    sender = ec.derive_private_key(11, curve)
    return (
        (7).to_bytes(curve.key_size // 8, "big"),
        ec_point(recipient),
        ec_point(sender),
        sender.exchange(ec.ECDH(), recipient.public_key()),
    )


def application_envelope(alg_id, spec_rev, agreement, kem_ct, mode):
    info = struct.pack(">I", len(CONTEXT)) + b"".join(
        prefixed(key.encode(), ">I") + prefixed(value.encode(), ">I")
        for key, value in sorted(CONTEXT.items())
    )
    suite = b"HPKE" + struct.pack(">HHH", alg_id, 2, 2)

    def labeled_extract(salt, label, data):
        return hmac.digest(salt, b"HPKE-v1" + suite + label + data, "sha384")

    def labeled_expand(secret, label, data, length):
        return HKDFExpand(
            algorithm=hashes.SHA384(),
            length=length,
            info=struct.pack(">H", length) + b"HPKE-v1" + suite + label + data,
        ).derive(secret)

    psk, psk_id = (PSK, PSK_ID) if mode else (b"", b"")
    schedule_context = (
        bytes([mode])
        + labeled_extract(b"", b"psk_id_hash", psk_id)
        + labeled_extract(b"", b"info_hash", info)
    )
    secret = labeled_extract(agreement, b"secret", psk)
    key = labeled_expand(secret, b"key", schedule_context, 32)
    nonce = labeled_expand(secret, b"base_nonce", schedule_context, 12)
    exporter = labeled_expand(secret, b"exp", schedule_context, 48)
    header = (
        b"RKME"
        + struct.pack(">BBHHH16sI", 1, mode + 1, alg_id, 2, 2, KEY_UUID.bytes, KEY_VERSION)
        + prefixed(spec_rev, ">B")
        + prefixed(kem_ct, ">H")
    )
    aad = header + hashlib.sha384(info).digest()
    ciphertext = AESGCM(key).encrypt(nonce, PLAINTEXT, aad)
    return {
        "mode": mode,
        "envelope": (header + nonce + prefixed(ciphertext, ">I")).hex(),
        "exported": labeled_expand(exporter, b"sec", EXPORT_CONTEXT, 32).hex(),
    }


def hpke_vectors():
    acvp = json.loads((ROOT / "acvp/ml_kem_encapdecap_fips203.json").read_bytes())
    decapsulation = {
        case["tcId"]: case
        for group in acvp["testGroups"]
        if group["function"] == "decapsulation"
        for case in group["tests"]
        if case["reason"] == "valid decapsulation"
    }
    suites = []
    for alg_id, tc_id, revision, curve in SUITES:
        case = decapsulation[tc_id]
        pq_ct = bytes.fromhex(case["c"])
        pq_shared = bytes.fromhex(case["k"])
        spec_rev = revision.encode()
        suite = {"alg_id": alg_id, "acvp_tc_id": tc_id}
        if curve is None:
            agreement, kem_ct = pq_shared, pq_ct
        else:
            secret, public, ephemeral, shared = hybrid_agreement(curve)
            kem_ct = pq_ct + ephemeral
            info = spec_rev + b"".join(prefixed(field, ">H") for field in (pq_ct, ephemeral, public))
            agreement = HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=b"rust-kms-hybrid-kem-v1",
                info=info,
            ).derive(pq_shared + shared)
            suite.update(classical_secret=secret.hex(), classical_public=public.hex())
        suite["cases"] = [
            application_envelope(alg_id, spec_rev, agreement, kem_ct, mode) for mode in (0, 1)
        ]
        suites.append(suite)
    return {
        "plaintext": PLAINTEXT.hex(),
        "context": CONTEXT,
        "psk": PSK.hex(),
        "psk_id": PSK_ID.hex(),
        "export_context": EXPORT_CONTEXT.hex(),
        "suites": suites,
    }


def signature_vectors():
    p384 = ec.derive_private_key(23, ec.SECP384R1())
    der = p384.sign(PLAINTEXT, ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))
    return {
        "message": PLAINTEXT.hex(),
        "ecdsa_p384_sha384": {
            "public": ec_point(p384).hex(),
            "signature": der.hex(),
            "raw_signature": (r.to_bytes(48, "big") + s.to_bytes(48, "big")).hex(),
            "spki": p384.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ).hex(),
        },
        "ed25519": {
            "public": ed.public_key().public_bytes_raw().hex(),
            "signature": ed.sign(PLAINTEXT).hex(),
            "spki": ed.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ).hex(),
        },
    }


if __name__ == "__main__":
    for filename, vectors in [
        ("rkme_hpke_v1.json", hpke_vectors()),
        ("classical_signature_encodings.json", signature_vectors()),
    ]:
        (ROOT / filename).write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
