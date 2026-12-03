from __future__ import annotations

import pytest

from pqcscan.cli import parse_target


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("https://example.com/path?q=1", ("example.com", 443)),
        ("https://example.com:9443", ("example.com", 9443)),
        ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
        ("2001:db8::1", ("2001:db8::1", 443)),
    ],
)
def test_parse_target(text: str, expected: tuple[str, int]) -> None:
    assert parse_target(text) == expected


@pytest.mark.parametrize("text", ["example.com:0", "example.com:99999", "example.com:abc", ":443"])
def test_parse_target_rejects_bad_input(text: str) -> None:
    with pytest.raises(ValueError):
        parse_target(text)
