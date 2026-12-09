"""Detect which TLS 1.3 key-exchange groups a server will negotiate.

How it works
------------
In a TLS 1.3 ClientHello the client lists the key-exchange groups it supports
(the ``supported_groups`` extension) and may send public keys for some of them
up front (the ``key_share`` extension). If the server supports a listed group
but the client sent no key for it, RFC 8446 section 4.1.4 says the server must
answer with a HelloRetryRequest (HRR) naming the group it wants.

So each probe offers exactly one group and an empty ``key_share`` list:

* an HRR naming that group      -> the server supports it
* a TLS alert or a closed socket -> it does not

Because no key material is ever sent, we can test for ML-KEM support without
an ML-KEM implementation, and no handshake is ever completed.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass
from enum import Enum


@dataclass(frozen=True)
class KeyExchangeGroup:
    """A TLS ``NamedGroup`` as registered with IANA."""

    code: int
    name: str
    post_quantum: bool
    final_codepoint: bool  # False for pre-standard drafts that clients have dropped


GROUPS: tuple[KeyExchangeGroup, ...] = (
    # Hybrids: a classical curve and ML-KEM (FIPS 203) combined. The default in
    # current browsers and CDNs.
    KeyExchangeGroup(0x11EC, "X25519MLKEM768", post_quantum=True, final_codepoint=True),
    KeyExchangeGroup(0x11EB, "SecP256r1MLKEM768", post_quantum=True, final_codepoint=True),
    KeyExchangeGroup(0x11ED, "SecP384r1MLKEM1024", post_quantum=True, final_codepoint=True),
    # ML-KEM on its own, without a classical component.
    KeyExchangeGroup(0x0201, "MLKEM768", post_quantum=True, final_codepoint=True),
    KeyExchangeGroup(0x0202, "MLKEM1024", post_quantum=True, final_codepoint=True),
    # Pre-standard Kyber draft. Browsers have moved to X25519MLKEM768.
    KeyExchangeGroup(0x6399, "X25519Kyber768Draft00", post_quantum=True, final_codepoint=False),
    # Classical baselines, so the report can show what the server does support.
    KeyExchangeGroup(0x001D, "x25519", post_quantum=False, final_codepoint=True),
    KeyExchangeGroup(0x0017, "secp256r1", post_quantum=False, final_codepoint=True),
)


class Outcome(Enum):
    SUPPORTED = "supported"
    NOT_SUPPORTED = "not supported"
    ERROR = "error"


@dataclass(frozen=True)
class GroupProbeResult:
    group: KeyExchangeGroup
    outcome: Outcome
    detail: str


class ProtocolError(Exception):
    """The server sent bytes that are not valid TLS for this exchange."""


class _ConnectionClosed(Exception):
    """The peer closed the connection before sending a full message."""


# --- Wire-format constants (RFC 8446) ---------------------------------------

RECORD_ALERT = 0x15
RECORD_HANDSHAKE = 0x16
_MAX_RECORD_LENGTH = 2**14 + 256
# A ServerHello or HelloRetryRequest is a few hundred bytes. Refusing anything
# far larger stops a hostile server from making the scanner buffer up to 16 MB.
_MAX_HANDSHAKE_MESSAGE = 2**16

_HANDSHAKE_CLIENT_HELLO = 0x01
_HANDSHAKE_SERVER_HELLO = 0x02

_EXT_SERVER_NAME = 0x0000
_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_SIGNATURE_ALGORITHMS = 0x000D
_EXT_SUPPORTED_VERSIONS = 0x002B
_EXT_KEY_SHARE = 0x0033

_TLS12 = 0x0303  # legacy_version field; TLS 1.3 is negotiated by extension
_TLS13 = 0x0304

# A HelloRetryRequest is a ServerHello whose random field is this fixed value
# (the SHA-256 of "HelloRetryRequest").
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)  # AES-128-GCM, AES-256-GCM, ChaCha20
# fmt: off
_SIGNATURE_ALGORITHMS = (
    0x0403, 0x0503, 0x0603,  # ECDSA with SHA-256/384/512
    0x0804, 0x0805, 0x0806,  # RSA-PSS with SHA-256/384/512
    0x0807,                  # Ed25519
    0x0401, 0x0501, 0x0601,  # RSA PKCS#1 v1.5 with SHA-256/384/512
)
# fmt: on

_ALERT_NAMES = {
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
}


# --- Building the ClientHello -------------------------------------------------


def _u8_prefixed(data: bytes) -> bytes:
    return struct.pack("!B", len(data)) + data


def _u16_prefixed(data: bytes) -> bytes:
    return struct.pack("!H", len(data)) + data


def _u24_prefixed(data: bytes) -> bytes:
    return struct.pack("!I", len(data))[1:] + data


def _u16_list(values: tuple[int, ...]) -> bytes:
    return b"".join(struct.pack("!H", value) for value in values)


def _extension(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!H", ext_type) + _u16_prefixed(body)


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def build_client_hello(
    server_name: str | None,
    group: int,
    *,
    random: bytes | None = None,
    session_id: bytes | None = None,
) -> bytes:
    """Return a TLS record holding a ClientHello that offers only ``group``.

    ``random`` and ``session_id`` default to fresh random bytes; tests pass
    fixed values so the output is reproducible.
    """
    random = os.urandom(32) if random is None else random
    session_id = os.urandom(32) if session_id is None else session_id

    extensions = []
    if server_name and not _is_ip_address(server_name):
        # RFC 6066: a list holding one entry of type host_name (0).
        entry = b"\x00" + _u16_prefixed(server_name.encode("idna"))
        extensions.append(_extension(_EXT_SERVER_NAME, _u16_prefixed(entry)))
    extensions += [
        _extension(_EXT_SUPPORTED_VERSIONS, _u8_prefixed(struct.pack("!H", _TLS13))),
        _extension(_EXT_SUPPORTED_GROUPS, _u16_prefixed(struct.pack("!H", group))),
        _extension(_EXT_SIGNATURE_ALGORITHMS, _u16_prefixed(_u16_list(_SIGNATURE_ALGORITHMS))),
        # Empty client_shares: the server has to ask for a key with an HRR.
        _extension(_EXT_KEY_SHARE, _u16_prefixed(b"")),
    ]

    body = (
        struct.pack("!H", _TLS12)
        + random
        + _u8_prefixed(session_id)
        + _u16_prefixed(_u16_list(_CIPHER_SUITES))
        + _u8_prefixed(b"\x00")  # compression methods: null only
        + _u16_prefixed(b"".join(extensions))
    )
    handshake = struct.pack("!B", _HANDSHAKE_CLIENT_HELLO) + _u24_prefixed(body)
    # The record-layer version is 0x0301 for maximum middlebox compatibility.
    return struct.pack("!BH", RECORD_HANDSHAKE, 0x0301) + _u16_prefixed(handshake)


# --- Parsing the server's reply ----------------------------------------------


class _Reader:
    """Bounds-checked reader for TLS's length-prefixed structures."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def take(self, n: int) -> bytes:
        if n > self.remaining:
            raise ProtocolError("message is truncated")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def uint(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, length_size: int) -> bytes:
        return self.take(self.uint(length_size))


@dataclass(frozen=True)
class ServerHello:
    is_retry_request: bool
    cipher_suite: int
    selected_version: int | None
    selected_group: int | None


def parse_server_hello(message: bytes) -> ServerHello:
    """Parse a ServerHello or HelloRetryRequest handshake message."""
    reader = _Reader(message)
    if reader.uint(1) != _HANDSHAKE_SERVER_HELLO:
        raise ProtocolError("expected a ServerHello")
    body = _Reader(reader.vector(3))
    body.uint(2)  # legacy_version
    random = body.take(32)
    body.vector(1)  # legacy_session_id_echo
    cipher_suite = body.uint(2)
    body.uint(1)  # legacy_compression_method

    selected_version = None
    selected_group = None
    extensions = _Reader(body.vector(2)) if body.remaining else _Reader(b"")
    while extensions.remaining:
        ext_type = extensions.uint(2)
        data = extensions.vector(2)
        if ext_type == _EXT_SUPPORTED_VERSIONS and len(data) == 2:
            selected_version = int.from_bytes(data, "big")
        elif ext_type == _EXT_KEY_SHARE and len(data) >= 2:
            # In an HRR this is the requested group; in a ServerHello it is a
            # KeyShareEntry, which also starts with the group.
            selected_group = int.from_bytes(data[:2], "big")

    return ServerHello(
        is_retry_request=random == HRR_RANDOM,
        cipher_suite=cipher_suite,
        selected_version=selected_version,
        selected_group=selected_group,
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise _ConnectionClosed
        buf += chunk
    return bytes(buf)


def read_first_message(sock: socket.socket) -> tuple[int, bytes]:
    """Read the server's first message.

    Returns ``(RECORD_ALERT, alert_bytes)`` or ``(RECORD_HANDSHAKE, message)``.
    A handshake message may be split across several records, so records are
    joined until one whole message is available.
    """
    handshake = bytearray()
    while True:
        content_type, _version, length = struct.unpack("!BHH", _recv_exact(sock, 5))
        if length > _MAX_RECORD_LENGTH:
            raise ProtocolError(f"record length {length} exceeds the TLS maximum")
        payload = _recv_exact(sock, length)

        if content_type == RECORD_ALERT:
            return RECORD_ALERT, payload
        if content_type != RECORD_HANDSHAKE:
            raise ProtocolError(f"unexpected record type {content_type}")

        handshake += payload
        if len(handshake) >= 4:
            message_length = int.from_bytes(handshake[1:4], "big")
            if message_length > _MAX_HANDSHAKE_MESSAGE:
                raise ProtocolError(f"handshake message length {message_length} is implausibly large")
            if len(handshake) >= 4 + message_length:
                return RECORD_HANDSHAKE, bytes(handshake[: 4 + message_length])


def interpret_response(group: KeyExchangeGroup, content_type: int, payload: bytes) -> GroupProbeResult:
    """Turn the server's first message into a probe result."""
    if content_type == RECORD_ALERT:
        code = payload[1] if len(payload) >= 2 else None
        name = _ALERT_NAMES.get(code, f"alert {code}") if code is not None else "an alert"
        return GroupProbeResult(group, Outcome.NOT_SUPPORTED, f"server sent {name}")

    try:
        hello = parse_server_hello(payload)
    except ProtocolError as exc:
        return GroupProbeResult(group, Outcome.ERROR, str(exc))

    if not hello.is_retry_request:
        return GroupProbeResult(
            group, Outcome.ERROR, "server sent a ServerHello where a HelloRetryRequest was expected"
        )
    if hello.selected_group != group.code:
        requested = "nothing" if hello.selected_group is None else f"0x{hello.selected_group:04x}"
        return GroupProbeResult(group, Outcome.ERROR, f"HelloRetryRequest asked for {requested}")
    return GroupProbeResult(group, Outcome.SUPPORTED, "server asked for this group")


def probe_group(
    host: str,
    port: int,
    group: KeyExchangeGroup,
    *,
    server_name: str | None = None,
    timeout: float = 5.0,
) -> GroupProbeResult:
    """Open one connection and test whether the server accepts ``group``."""
    hello = build_client_hello(server_name or host, group.code)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(hello)
            content_type, payload = read_first_message(sock)
    except _ConnectionClosed:
        # Some servers close the socket instead of sending an alert.
        return GroupProbeResult(group, Outcome.NOT_SUPPORTED, "server closed the connection")
    except (OSError, ProtocolError) as exc:
        return GroupProbeResult(group, Outcome.ERROR, str(exc) or type(exc).__name__)
    return interpret_response(group, content_type, payload)


def probe_groups(
    host: str,
    port: int,
    groups: tuple[KeyExchangeGroup, ...] = GROUPS,
    *,
    server_name: str | None = None,
    timeout: float = 5.0,
) -> list[GroupProbeResult]:
    """Probe each group in turn; one short connection per group."""
    return [probe_group(host, port, group, server_name=server_name, timeout=timeout) for group in groups]
