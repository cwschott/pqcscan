# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report them privately through GitHub: on this repository's **Security** tab,
choose **Report a vulnerability**. I aim to reply within a week.

## Scope

pqcscan is a client: it connects to servers you name and reads their
responses. Reports are most useful if they involve:

- a server response that crashes the scanner, hangs it, or makes it use
  excessive memory
- output that reports a server as post-quantum ready when it is not, or the
  reverse
- anything in the build or CI setup that could let someone change the code
  that users install

## Supported versions

Only the latest commit on `main` is supported.
