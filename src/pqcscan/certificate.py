"""Complete a normal TLS handshake and describe the server's certificate."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, replace
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier, SignatureAlgorithmOID

# NIST post-quantum signature algorithms (FIPS 204 and FIPS 205). The same OID
# names the key type and the signature algorithm.
_PQ_SIGNATURE_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)},
}

# Readable names for the classical signature OIDs the cryptography library knows.
_SIGNATURE_NAMES = {
    value.dotted_string: name
    for name, value in vars(SignatureAlgorithmOID).items()
    if isinstance(value, ObjectIdentifier)
}


@dataclass(frozen=True)
class CertificateInfo:
    subject: str
    issuer: str
    not_after: datetime
    key_algorithm: str  # "RSA", "ECDSA", "Ed25519", "ML-DSA-65", ...
    key_size: int | None  # bits, for RSA and ECDSA
    curve: str | None  # for ECDSA
    signature_algorithm: str  # how the CA signed this certificate
    post_quantum_key: bool
    post_quantum_signature: bool


@dataclass(frozen=True)
class ConnectionInfo:
    tls_version: str
    cipher: str
    certificate: CertificateInfo
    verified: bool
    verify_error: str | None = None


def _common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else name.rfc4514_string()


def describe_certificate(der: bytes) -> CertificateInfo:
    """Classify the key and signature algorithms of a DER-encoded certificate."""
    cert = x509.load_der_x509_certificate(der)

    key_oid = cert.public_key_algorithm_oid.dotted_string
    key_size: int | None = None
    curve: str | None = None
    if key_oid in _PQ_SIGNATURE_OIDS:
        key_algorithm = _PQ_SIGNATURE_OIDS[key_oid]
    else:
        try:
            key = cert.public_key()
        except UnsupportedAlgorithm:
            key = None
        if isinstance(key, rsa.RSAPublicKey):
            key_algorithm, key_size = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key_algorithm, key_size, curve = "ECDSA", key.key_size, key.curve.name
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key_algorithm = "Ed25519"
        elif isinstance(key, ed448.Ed448PublicKey):
            key_algorithm = "Ed448"
        else:
            key_algorithm = f"unrecognized ({key_oid})"

    sig_oid = cert.signature_algorithm_oid.dotted_string
    signature_algorithm = _PQ_SIGNATURE_OIDS.get(sig_oid) or _SIGNATURE_NAMES.get(sig_oid, sig_oid)

    return CertificateInfo(
        subject=_common_name(cert.subject),
        issuer=_common_name(cert.issuer),
        not_after=cert.not_valid_after_utc,
        key_algorithm=key_algorithm,
        key_size=key_size,
        curve=curve,
        signature_algorithm=signature_algorithm,
        post_quantum_key=key_oid in _PQ_SIGNATURE_OIDS,
        post_quantum_signature=sig_oid in _PQ_SIGNATURE_OIDS,
    )


def _handshake(host: str, port: int, server_name: str, timeout: float, *, verify: bool) -> ConnectionInfo:
    context = ssl.create_default_context()
    if not verify:
        # Used only to read the certificate after verification has already
        # failed, so the report can still say what the server presents.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=server_name) as tls,
    ):
        der = tls.getpeercert(binary_form=True)
        cipher = tls.cipher()
        version = tls.version()
    if der is None:
        raise ssl.SSLError("server did not present a certificate")
    return ConnectionInfo(
        tls_version=version or "unknown",
        cipher=cipher[0] if cipher else "unknown",
        certificate=describe_certificate(der),
        verified=verify,
    )


def fetch_connection_info(
    host: str, port: int, *, server_name: str | None = None, timeout: float = 5.0
) -> ConnectionInfo:
    """Connect as a normal client would and report the TLS version and certificate.

    Certificate verification is attempted first. If it fails, the handshake is
    repeated without verification and the failure is recorded in the result.
    """
    name = server_name or host
    try:
        return _handshake(host, port, name, timeout, verify=True)
    except ssl.SSLCertVerificationError as exc:
        info = _handshake(host, port, name, timeout, verify=False)
        return replace(info, verified=False, verify_error=exc.verify_message or str(exc))
