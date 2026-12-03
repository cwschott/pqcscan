"""Turn raw scan data into findings and an overall readiness level."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .certificate import ConnectionInfo
from .tls_probe import GroupProbeResult, Outcome


class Status(Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    UNKNOWN = "unknown"


class Readiness(Enum):
    READY = "ready"
    TRANSITIONAL = "transitional"
    NOT_READY = "not ready"
    UNKNOWN = "unknown"


READINESS_EXPLANATIONS = {
    Readiness.READY: "post-quantum key exchange and a post-quantum certificate",
    Readiness.TRANSITIONAL: "post-quantum key exchange, classical certificate",
    Readiness.NOT_READY: "no post-quantum key exchange for current clients",
    Readiness.UNKNOWN: "the key exchange could not be tested",
}


@dataclass(frozen=True)
class Finding:
    check: str
    status: Status
    summary: str
    advice: str = ""


@dataclass(frozen=True)
class Assessment:
    readiness: Readiness
    findings: tuple[Finding, ...]

    @property
    def has_failures(self) -> bool:
        return any(f.status is Status.FAIL for f in self.findings)


def _names(results: list[GroupProbeResult]) -> str:
    return ", ".join(r.group.name for r in results)


def check_tls_version(connection: ConnectionInfo | None) -> Finding:
    if connection is None:
        return Finding("TLS version", Status.UNKNOWN, "no TLS handshake completed")
    if connection.tls_version == "TLSv1.3":
        return Finding("TLS version", Status.PASS, connection.tls_version)
    return Finding(
        "TLS version",
        Status.FAIL,
        f"{connection.tls_version} (post-quantum key exchange needs TLS 1.3)",
        "Enable TLS 1.3 on the server or load balancer.",
    )


def check_key_exchange(probes: list[GroupProbeResult]) -> Finding:
    pq = [p for p in probes if p.group.post_quantum]
    current = [p for p in pq if p.outcome is Outcome.SUPPORTED and p.group.final_codepoint]
    draft = [p for p in pq if p.outcome is Outcome.SUPPORTED and not p.group.final_codepoint]
    errors = [p for p in pq if p.outcome is Outcome.ERROR]

    if current:
        return Finding("Key exchange", Status.PASS, f"supports {_names(current)}")
    if draft:
        return Finding(
            "Key exchange",
            Status.WARN,
            f"only the pre-standard {_names(draft)}",
            "Clients have moved to X25519MLKEM768; enable it alongside or instead.",
        )
    if errors:
        return Finding(
            "Key exchange",
            Status.UNKNOWN,
            f"could not test {_names(errors)}: {errors[0].detail}",
        )
    return Finding(
        "Key exchange",
        Status.FAIL,
        "no post-quantum groups; recorded traffic could be decrypted later",
        "Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, or a CDN that offers it).",
    )


def check_certificate_key(connection: ConnectionInfo | None) -> Finding:
    if connection is None:
        return Finding("Certificate key", Status.UNKNOWN, "no certificate retrieved")
    cert = connection.certificate
    if cert.post_quantum_key:
        return Finding("Certificate key", Status.PASS, f"{cert.key_algorithm} (post-quantum)")

    description = cert.key_algorithm
    if cert.key_size:
        description += f" {cert.key_size}-bit"
    if cert.key_algorithm == "RSA" and cert.key_size is not None and cert.key_size < 2048:
        return Finding(
            "Certificate key",
            Status.FAIL,
            f"{description} is too weak even against classical attacks",
            "Reissue with at least RSA 2048 or ECDSA P-256.",
        )
    return Finding(
        "Certificate key",
        Status.WARN,
        f"{description} is quantum-vulnerable",
        "Expected for now: post-quantum certificates are still rare on the public web. "
        "Track your CA's ML-DSA plans; NIST IR 8547 deprecates RSA and ECC after 2030.",
    )


def check_certificate_signature(connection: ConnectionInfo | None) -> Finding:
    if connection is None:
        return Finding("CA signature", Status.UNKNOWN, "no certificate retrieved")
    algorithm = connection.certificate.signature_algorithm
    if connection.certificate.post_quantum_signature:
        return Finding("CA signature", Status.PASS, f"{algorithm} (post-quantum)")
    if "SHA1" in algorithm or "MD5" in algorithm:
        return Finding(
            "CA signature",
            Status.FAIL,
            f"{algorithm} uses a broken hash",
            "Reissue the certificate with SHA-256 or stronger.",
        )
    return Finding("CA signature", Status.WARN, f"{algorithm} is quantum-vulnerable")


def check_trust(connection: ConnectionInfo | None) -> Finding:
    if connection is None:
        return Finding("Certificate trust", Status.UNKNOWN, "no certificate retrieved")
    if connection.verified:
        return Finding("Certificate trust", Status.PASS, "chain and hostname verified")
    return Finding(
        "Certificate trust",
        Status.FAIL,
        connection.verify_error or "verification failed",
        "Fix the certificate chain before worrying about quantum attacks.",
    )


def assess(connection: ConnectionInfo | None, probes: list[GroupProbeResult]) -> Assessment:
    key_exchange = check_key_exchange(probes)
    findings = (
        check_tls_version(connection),
        key_exchange,
        check_certificate_key(connection),
        check_certificate_signature(connection),
        check_trust(connection),
    )

    if key_exchange.status is Status.UNKNOWN:
        readiness = Readiness.UNKNOWN
    elif key_exchange.status is not Status.PASS:
        readiness = Readiness.NOT_READY
    elif connection is not None and connection.certificate.post_quantum_key:
        readiness = Readiness.READY
    else:
        readiness = Readiness.TRANSITIONAL
    return Assessment(readiness, findings)
