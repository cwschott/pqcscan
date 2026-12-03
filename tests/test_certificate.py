from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from helpers import der, make_certificate
from pqcscan.certificate import describe_certificate


def test_describes_rsa_certificate() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    info = describe_certificate(der(make_certificate(key, "rsa.test")))
    assert (info.key_algorithm, info.key_size) == ("RSA", 2048)
    assert info.signature_algorithm == "RSA_WITH_SHA256"
    assert info.subject == "rsa.test"
    assert not info.post_quantum_key


def test_describes_ecdsa_certificate() -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    info = describe_certificate(der(make_certificate(key, hash_algorithm=hashes.SHA384())))
    assert (info.key_algorithm, info.key_size, info.curve) == ("ECDSA", 384, "secp384r1")
    assert info.signature_algorithm == "ECDSA_WITH_SHA384"
