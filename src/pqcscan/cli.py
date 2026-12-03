"""Command-line interface: ``pqcscan example.com [more hosts...]``."""

from __future__ import annotations

import argparse
import dataclasses
import json
import ssl
import sys
import textwrap
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any
from urllib.parse import urlsplit

from .assess import READINESS_EXPLANATIONS, Assessment, assess
from .certificate import ConnectionInfo, fetch_connection_info
from .tls_probe import GROUPS, GroupProbeResult, probe_groups

EXIT_OK = 0
EXIT_FINDINGS = 1  # at least one FAIL finding
EXIT_ERROR = 2  # a target could not be reached at all


@dataclass(frozen=True)
class ScanReport:
    host: str
    port: int
    connection: ConnectionInfo | None
    connection_error: str | None
    probes: list[GroupProbeResult]
    assessment: Assessment | None


def parse_target(text: str, default_port: int = 443) -> tuple[str, int]:
    """Accept ``host``, ``host:port``, ``[ipv6]:port`` or a URL."""
    if "://" in text:
        parts = urlsplit(text)
        if not parts.hostname:
            raise ValueError(f"no host in {text!r}")
        return parts.hostname, parts.port or default_port

    host, port_text = text, ""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port_text = rest.removeprefix(":")
    elif text.count(":") == 1:  # more than one colon means a bare IPv6 address
        host, port_text = text.split(":")

    if not host:
        raise ValueError(f"no host in {text!r}")
    if not port_text:
        return host, default_port
    if not port_text.isdigit() or not 0 < int(port_text) < 65536:
        raise ValueError(f"invalid port in {text!r}")
    return host, int(port_text)


def scan(host: str, port: int, *, timeout: float) -> ScanReport:
    try:
        connection = fetch_connection_info(host, port, timeout=timeout)
    except (OSError, ssl.SSLError) as exc:
        # Unreachable or not speaking TLS: probing groups would only time out.
        return ScanReport(host, port, None, str(exc) or type(exc).__name__, [], None)

    probes = probe_groups(host, port, GROUPS, timeout=timeout)
    return ScanReport(host, port, connection, None, probes, assess(connection, probes))


def format_report(report: ScanReport, *, verbose: bool = False) -> str:
    lines = [f"{report.host}:{report.port}"]
    if report.assessment is None:
        lines.append(f"  Error: {report.connection_error}")
        return "\n".join(lines)

    readiness = report.assessment.readiness
    lines.append(f"  Readiness: {readiness.value.upper()} ({READINESS_EXPLANATIONS[readiness]})")
    lines.append("")
    indent = " " * 32
    for finding in report.assessment.findings:
        status = f"[{finding.status.value.upper()}]"
        lines.append(f"  {status:<10} {finding.check:<18} {finding.summary}")
        if finding.advice:
            lines.extend(
                textwrap.wrap(
                    f"-> {finding.advice}", width=100, initial_indent=indent, subsequent_indent=indent + "   "
                )
            )

    if verbose:
        lines.append("")
        lines.append("  Key-exchange groups:")
        for probe in report.probes:
            lines.append(f"    {probe.group.name:<22} {probe.outcome.value:<14} {probe.detail}")
    return "\n".join(lines)


def _to_jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _to_jsonable(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqcscan",
        description="Check whether TLS servers are ready for post-quantum cryptography.",
        epilog="Only scan systems you own or have permission to test.",
    )
    parser.add_argument("targets", nargs="+", help="host, host:port, or https:// URL")
    parser.add_argument("--port", type=int, default=443, help="default port (default: 443)")
    parser.add_argument("--timeout", type=float, default=5.0, help="seconds per connection")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="show every group probed")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    targets = []
    for text in args.targets:
        try:
            targets.append(parse_target(text, args.port))
        except ValueError as exc:
            parser.error(str(exc))

    reports = [scan(host, port, timeout=args.timeout) for host, port in targets]

    if args.json:
        print(json.dumps(_to_jsonable(reports), indent=2))
    else:
        print("\n\n".join(format_report(r, verbose=args.verbose) for r in reports))

    if any(r.assessment is None for r in reports):
        return EXIT_ERROR
    if any(r.assessment is not None and r.assessment.has_failures for r in reports):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
