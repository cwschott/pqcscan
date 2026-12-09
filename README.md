# pqcscan
[![tests](https://github.com/cwschott/pqcscan/actions/workflows/tests.yml/badge.svg)](https://github.com/cwschott/pqcscan/actions/workflows/tests.yml)

A command-line tool that checks whether a TLS server is ready for
post-quantum cryptography (PQC).

For each host it reports:

- whether the server negotiates a **post-quantum key exchange** (ML-KEM,
  FIPS 203), which protects traffic against "harvest now, decrypt later"
- what kind of **certificate** it presents (RSA, ECDSA, or post-quantum ML-DSA)
- the **TLS version**, and whether the certificate chain verifies
- an overall readiness level: `READY`, `TRANSITIONAL`, or `NOT READY`

Only scan systems you own or have permission to test.

## Why

In June 2026, Executive Order 14412 set federal deadlines of 2030 for
post-quantum key exchange and 2031 for post-quantum signatures on
high-value systems, years ahead of the earlier 2035 target. NIST IR 8547 deprecates RSA and elliptic-curve
cryptography after 2030 and disallows them after 2035. In December 2026,
Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle
jointly urged organizations to adopt NIST's PQC standards "as soon as
possible."

The first question in any migration is "what do we have today?" This tool
answers it for TLS endpoints.

## Install

```bash
git clone https://github.com/cwschott/pqcscan.git
cd pqcscan
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Requires Python 3.10+ and the `cryptography` package.

## Usage

```bash
pqcscan example.com
pqcscan example.com:8443 https://another.example/login
pqcscan -v example.com        # also list every key-exchange group probed
pqcscan --json example.com    # machine-readable output
```

Exit codes: `0` no failures, `1` at least one `FAIL` finding, `2` a target was
unreachable. That makes it usable as a CI check.

## Example results

Scans run on December 3, 2026.

Cloudflare supports the standard hybrid post-quantum key exchange (and still
accepts the older Kyber draft for legacy clients), but like nearly every site
it uses a classical certificate:

```
$ pqcscan -v cloudflare.com
cloudflare.com:443
  Readiness: TRANSITIONAL (post-quantum key exchange, classical certificate)

  [PASS]     TLS version        TLSv1.3
  [PASS]     Key exchange       supports X25519MLKEM768
  [WARN]     Certificate key    ECDSA 256-bit is quantum-vulnerable
                                -> Expected for now: post-quantum certificates are still rare on the
                                   public web. Track your CA's ML-DSA plans; NIST IR 8547 deprecates
                                   RSA and ECC after 2030.
  [WARN]     CA signature       ECDSA_WITH_SHA256 is quantum-vulnerable
  [PASS]     Certificate trust  chain and hostname verified

  Key-exchange groups:
    X25519MLKEM768         supported      server asked for this group
    SecP256r1MLKEM768      not supported  server sent handshake_failure
    SecP384r1MLKEM1024     not supported  server sent handshake_failure
    MLKEM768               not supported  server sent handshake_failure
    MLKEM1024              not supported  server sent handshake_failure
    X25519Kyber768Draft00  supported      server asked for this group
    x25519                 supported      server asked for this group
    secp256r1              supported      server asked for this group
```

Indiana University's main website negotiates TLS 1.3 with classical key
exchange only, so traffic to it today has no protection against a future
quantum attacker:

```
$ pqcscan iu.edu
iu.edu:443
  Readiness: NOT READY (no post-quantum key exchange for current clients)

  [PASS]     TLS version        TLSv1.3
  [FAIL]     Key exchange       no post-quantum groups; recorded traffic could be decrypted later
                                -> Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, or a
                                   CDN that offers it).
  [WARN]     Certificate key    RSA 2048-bit is quantum-vulnerable
                                -> Expected for now: post-quantum certificates are still rare on the
                                   public web. Track your CA's ML-DSA plans; NIST IR 8547 deprecates
                                   RSA and ECC after 2030.
  [WARN]     CA signature       RSA_WITH_SHA256 is quantum-vulnerable
  [PASS]     Certificate trust  chain and hostname verified
```

These results cover each site's public web front end only, not every system
the organization runs.

## Readiness levels

| Level          | Meaning                                                        |
|----------------|----------------------------------------------------------------|
| `READY`        | Post-quantum key exchange and a post-quantum certificate        |
| `TRANSITIONAL` | Post-quantum key exchange, classical certificate (most of the PQ-enabled web today) |
| `NOT READY`    | No post-quantum key exchange that current clients use           |
| `UNKNOWN`      | The key-exchange probes errored, so no conclusion is drawn      |

Key exchange decides the level because it protects data *now*: traffic
recorded today can be decrypted once a capable attacker exists. Certificates
only need to be post-quantum before such an attacker exists, which is why a
classical certificate is a warning rather than a failure.

## How it works

### Key-exchange probing (`tls_probe.py`)

Python's `ssl` module can't choose which key-exchange group to offer, so the
tool writes its own TLS 1.3 ClientHello as raw bytes.

Each probe offers **one** group in `supported_groups` and sends an **empty**
`key_share` list. RFC 8446 §4.1.4 requires a server that supports the group,
but didn't receive a key for it, to answer with a HelloRetryRequest (HRR)
naming that group. So:

- HRR naming the offered group → **supported**
- TLS alert or closed connection → **not supported**
- anything else (timeout, reset, malformed reply) → **error**, reported as
  unknown rather than guessed

Because no key material is sent, testing for ML-KEM needs no ML-KEM
implementation, and no handshake is completed. The parser is bounds-checked and
reassembles a handshake message split across several TLS records.

### Certificate and version (`certificate.py`)

A normal handshake through Python's `ssl` module gets the TLS version and the
leaf certificate. Verification is tried first; if it fails, the handshake is
repeated without verification so the certificate can still be described, and
the failure is reported. The key and signature algorithms are classified by
OID, including ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

### Assessment (`assess.py`)

Pure functions turn the raw data into findings (`PASS`, `WARN`, `FAIL`,
`UNKNOWN`) and a readiness level. No network access, so it is fully unit-tested.

## Limitations

- Checks the **leaf certificate only**, not intermediates or the root.
- Tests whether a group is **supported**, not which one the server prefers.
- TLS over TCP only: not QUIC/HTTP-3, SSH, VPNs or email.
- A server behind a CDN reports the CDN's configuration, not the origin's.
- One connection per group, sequentially (8 groups, so a scan takes a second or two).

## Using VS Code

The repo includes VS Code settings in `.vscode/`:

1. Open the folder and install the recommended extensions when prompted
   (Python, Python Debugger, Ruff).
2. Command Palette → **Python: Create Environment** → Venv. When asked, tick
   the `dev` dependency group so pytest, ruff and mypy are installed too.
3. **Run tests:** open the Testing panel (flask icon). Integration tests are
   skipped automatically if `openssl` isn't on your PATH.
4. **Run a scan:** open Run and Debug, choose **Scan a host**, and use
   **Run → Run Without Debugging** (⌃F5). Type a host when prompted.
5. **Step through the protocol:** set a breakpoint in `tls_probe.py` (for
   example in `parse_server_hello`) and run with the debugger (F5, or fn+F5
   on a Mac) to step through the server's reply byte by byte. Under the
   debugger, a host with a `FAIL` finding stops on `SystemExit: 1`: that is
   the intended exit code, not a crash. Click Continue or Stop.

## Development

```bash
pytest          # unit tests, plus integration tests against a local openssl s_server
ruff check . && ruff format --check .
mypy            # strict mode
```

The integration tests start `openssl s_server` limited to x25519 and P-256,
and check that the probe reports those groups as supported and ML-KEM as not
supported, against a real TLS stack rather than hand-built bytes.

## References

- [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) (§4.1.4, HelloRetryRequest)
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/ipd)
- [Executive Order 14412, Securing the Nation Against Advanced Cryptographic Attacks (Federal Register)](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks)
- [Tech companies' joint PQC statement, Dec 2026 (NBC News)](https://www.nbcnews.com/tech/tech-news/tech-giants-statement-upgrade-encryption-ai-advances-anthropic-nsa-rcna612556)
