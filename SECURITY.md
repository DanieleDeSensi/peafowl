# Security Policy

Peafowl parses untrusted network traffic, so memory-safety bugs in its
dissectors and in the L3/L4 parsing code (out-of-bounds reads or writes,
integer overflows, unbounded loops, crashes on malformed packets) are treated
as security issues.

## Supported versions

Security fixes are made on the `master` branch only. Tagged releases
(v1.0.0 and earlier) do not receive backported fixes; please build from
`master` if you process untrusted traffic.

| Version  | Supported |
|----------|-----------|
| `master` | Yes       |
| v1.0.0 and earlier | No |

## Reporting a vulnerability

Please **do not** open a public issue or pull request for a vulnerability
until it has been fixed.

Report it privately through GitHub:

1. Go to the **Security** tab of
   [DanieleDeSensi/peafowl](https://github.com/DanieleDeSensi/peafowl/security).
2. Click **Report a vulnerability**.
3. Fill in the advisory form.

Please include:

- the affected file and function (for example `src/inspectors/sip.c`,
  `parse_message`);
- the commit you tested;
- a description of the bug and its impact (crash, out-of-bounds read or
  write, information leak, ...);
- a reproducer, ideally a minimal `.pcap` or packet payload, and the
  sanitizer output (AddressSanitizer / UBSan) if you have it.

## What to expect

- We aim to acknowledge reports within 7 days.
- We will work with you on a fix in the advisory's temporary private fork,
  and agree on a disclosure date with you. Our default is to publish the advisory once a
  fix is merged into `master`.
- Reporters are credited in the advisory and, if they wish, in the README
  contributors list.

## Scope

In scope:

- the Peafowl library (`src/`, `include/`), including all protocol
  dissectors and IP/TCP reassembly;
- the C++ and Python bindings shipped in this repository.

Out of scope:

- the programs in `demo/` and the tests in `test/`, unless the bug is in
  library code they call;
- vulnerabilities in third-party dependencies (for example OpenSSL); please
  report those to the relevant project;
- denial of service through resource use that is expected for the traffic
  volume (for example memory growth on very large numbers of flows).
