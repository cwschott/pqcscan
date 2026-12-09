from __future__ import annotations

import struct

import pytest

from helpers import FakeSocket, alert, handshake_records, server_hello
from pqcscan.tls_probe import (
    GROUPS,
    RECORD_ALERT,
    RECORD_HANDSHAKE,
    Outcome,
    ProtocolError,
    _ConnectionClosed,
    _Reader,
    build_client_hello,
    interpret_response,
    parse_server_hello,
    read_first_message,
)

X25519MLKEM768 = next(g for g in GROUPS if g.name == "X25519MLKEM768")


def parse_client_hello_extensions(record: bytes) -> dict[int, bytes]:
    """Walk a ClientHello the way a server would and return its extensions."""
    content_type, _, length = struct.unpack("!BHH", record[:5])
    assert content_type == RECORD_HANDSHAKE
    assert length == len(record) - 5

    reader = _Reader(record[5:])
    assert reader.uint(1) == 0x01  # ClientHello
    body = _Reader(reader.vector(3))
    assert reader.remaining == 0
    assert body.uint(2) == 0x0303
    body.take(32)
    body.vector(1)
    body.vector(2)
    body.vector(1)
    extensions = _Reader(body.vector(2))
    assert body.remaining == 0

    found = {}
    while extensions.remaining:
        ext_type = extensions.uint(2)
        found[ext_type] = extensions.vector(2)
    return found


class TestBuildClientHello:
    def test_offers_only_the_requested_group_with_no_key_shares(self) -> None:
        extensions = parse_client_hello_extensions(build_client_hello("example.com", 0x11EC))
        assert extensions[0x000A] == b"\x00\x02\x11\xec"  # supported_groups
        assert extensions[0x0033] == b"\x00\x00"  # key_share: empty list
        assert extensions[0x002B] == b"\x02\x03\x04"  # supported_versions: TLS 1.3

    def test_includes_server_name(self) -> None:
        extensions = parse_client_hello_extensions(build_client_hello("example.com", 0x001D))
        assert extensions[0x0000].endswith(b"example.com")

    def test_omits_server_name_for_ip_addresses(self) -> None:
        extensions = parse_client_hello_extensions(build_client_hello("192.0.2.1", 0x001D))
        assert 0x0000 not in extensions

    def test_is_deterministic_with_fixed_randomness(self) -> None:
        kwargs = {"random": bytes(32), "session_id": bytes(32)}
        assert build_client_hello("a.test", 0x11EC, **kwargs) == build_client_hello(
            "a.test", 0x11EC, **kwargs
        )


class TestParseServerHello:
    def test_recognizes_hello_retry_request(self) -> None:
        hello = parse_server_hello(server_hello(0x11EC))
        assert hello.is_retry_request
        assert hello.selected_group == 0x11EC
        assert hello.selected_version == 0x0304

    def test_recognizes_plain_server_hello(self) -> None:
        assert not parse_server_hello(server_hello(0x001D, retry=False)).is_retry_request

    def test_rejects_truncated_message(self) -> None:
        with pytest.raises(ProtocolError):
            parse_server_hello(server_hello(0x11EC)[:20])

    def test_rejects_wrong_message_type(self) -> None:
        with pytest.raises(ProtocolError):
            parse_server_hello(b"\x0b" + server_hello(0x11EC)[1:])


class TestReadFirstMessage:
    def test_reads_message_split_across_records(self) -> None:
        message = server_hello(0x11EC)
        sock = FakeSocket(handshake_records(message, split_at=10))
        assert read_first_message(sock) == (RECORD_HANDSHAKE, message)  # type: ignore[arg-type]

    def test_returns_alerts(self) -> None:
        sock = FakeSocket(alert(40))
        assert read_first_message(sock) == (RECORD_ALERT, b"\x02\x28")  # type: ignore[arg-type]

    def test_raises_when_connection_closes_early(self) -> None:
        sock = FakeSocket(handshake_records(server_hello(0x11EC))[:12])
        with pytest.raises(_ConnectionClosed):
            read_first_message(sock)  # type: ignore[arg-type]

    def test_rejects_oversized_record(self) -> None:
        sock = FakeSocket(struct.pack("!BHH", RECORD_HANDSHAKE, 0x0303, 0xFFFF))
        with pytest.raises(ProtocolError):
            read_first_message(sock)  # type: ignore[arg-type]

    def test_rejects_implausibly_large_handshake_message(self) -> None:
        # A ServerHello header claiming a 16 MB body: the scanner should give up
        # at once rather than keep reading records into memory.
        header = b"\x02" + (2**24 - 1).to_bytes(3, "big")
        record = struct.pack("!BHH", RECORD_HANDSHAKE, 0x0303, len(header)) + header
        sock = FakeSocket(record)
        with pytest.raises(ProtocolError, match="implausibly large"):
            read_first_message(sock)  # type: ignore[arg-type]


class TestInterpretResponse:
    def test_matching_retry_request_means_supported(self) -> None:
        result = interpret_response(X25519MLKEM768, RECORD_HANDSHAKE, server_hello(0x11EC))
        assert result.outcome is Outcome.SUPPORTED

    def test_alert_means_not_supported(self) -> None:
        result = interpret_response(X25519MLKEM768, RECORD_ALERT, b"\x02\x28")
        assert result.outcome is Outcome.NOT_SUPPORTED
        assert "handshake_failure" in result.detail

    def test_retry_request_for_another_group_is_an_error(self) -> None:
        result = interpret_response(X25519MLKEM768, RECORD_HANDSHAKE, server_hello(0x001D))
        assert result.outcome is Outcome.ERROR

    def test_plain_server_hello_is_an_error(self) -> None:
        result = interpret_response(X25519MLKEM768, RECORD_HANDSHAKE, server_hello(0x11EC, retry=False))
        assert result.outcome is Outcome.ERROR
