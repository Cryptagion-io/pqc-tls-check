# pqc-tls-check

[![npm](https://img.shields.io/npm/v/pqc-tls-check)](https://www.npmjs.com/package/pqc-tls-check)
[![test](https://github.com/Cryptagion-io/pqc-tls-check/actions/workflows/test.yml/badge.svg)](https://github.com/Cryptagion-io/pqc-tls-check/actions/workflows/test.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24891951.svg)](https://doi.org/10.5281/zenodo.24891951)

Does your server accept **post-quantum key exchange**? `pqc-tls-check` tells you whether a TLS
server (a website, an API, a mail server with STARTTLS, any TLS port) negotiates the hybrid
**ML-KEM** groups standardised in FIPS 203 and used by browsers since 2024
(`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).

Hybrid ML-KEM protects today's traffic against "harvest now, decrypt later": data recorded
now and decrypted once a large quantum computer exists. It is the first post-quantum step
that NIST, ANSSI, BSI, the NCSC and the EU roadmap ask for.

- No dependencies, one file of logic, MIT licence.
- Command line, Node.js library and GitHub Action.
- Read-only: a few TLS handshakes, no HTTP request, no e-mail sent.

Also available as a web page, without installing anything:
[TLS quantum checker](https://www.cryptagion.io/tls-quantum-checker).

## Install

Needs **Node.js 24 or later** (it ships OpenSSL 3.5, the first OpenSSL with ML-KEM).

```bash
npx pqc-tls-check www.example.com
```

or `npm install -g pqc-tls-check`.

## Use

```text
$ pqc-tls-check www.cryptagion.io
www.cryptagion.io:443
  hybrid ML-KEM : yes (X25519MLKEM768)
  negotiated    : TLSv1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256
  TLS 1.0/1.1   : refused
  certificate   : RSA 2048, sha256WithRSAEncryption, issuer Let's Encrypt, 90 days, trusted
```

```bash
pqc-tls-check api.example.com:8443 www.example.com     # several targets, any port
pqc-tls-check --smtp mx1.example.com                    # mail server, SMTP STARTTLS on port 25
pqc-tls-check --require-hybrid --fail-on-legacy www.example.com   # exit code 1 if not compliant
pqc-tls-check --json www.example.com                    # full results as JSON
```

| Option | |
|---|---|
| `--smtp` | SMTP with STARTTLS (default port 25) |
| `--json` / `--markdown` | machine-readable output / Markdown table |
| `--summary <file>` | also append the Markdown table to a file |
| `--require-hybrid` | exit code 1 if a target does not accept hybrid ML-KEM |
| `--fail-on-legacy` | exit code 1 if a target accepts TLS 1.0 or 1.1 |
| `--no-legacy` | skip the TLS 1.0/1.1 test |
| `--ipv4` / `--ipv6` | connect over one address family |
| `--timeout <ms>` | per-step timeout (default 10000) |

Exit codes: `0` all passed, `1` a requirement failed or a target could not be checked,
`2` usage or runtime error.

## How it checks

Each target gets up to three handshakes, each on its own connection:

1. **modern offer**: hybrid and classical groups → the protocol, cipher and group the server
   picks, and its certificate (key, signature, issuer, validity, trust);
2. **hybrid only**: only ML-KEM hybrid groups, TLS 1.3 → does the server accept ML-KEM at all,
   even if it prefers a classical group when given the choice?
3. **legacy only**: only TLS 1.0 and 1.1 → are deprecated protocols still accepted?

"yes" means a handshake completed with an ML-KEM group. "no" means the server refused every
hybrid group. "unknown" means no clear answer (timeout, connection closed by a filter).

The certificate is reported but not "post-quantum": public certificate authorities do not issue
post-quantum (ML-DSA) TLS certificates yet. Key exchange is the part you can fix today.

## GitHub Action

```yaml
name: post-quantum TLS
on:
  schedule: [{ cron: '0 6 * * 1' }]   # every Monday
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: Cryptagion-io/pqc-tls-check@v1
        with:
          hosts: www.example.com, api.example.com:8443
          require-hybrid: true      # default
          fail-on-legacy: true      # default false
```

The results appear as a table in the job summary; the step fails if a requirement is not met.
The `result` output is the path of a JSON file with every detail.

| Input | Default | |
|---|---|---|
| `hosts` | | hosts as `host` or `host:port`, separated by spaces, commas or new lines |
| `smtp-hosts` | | mail servers, checked with SMTP STARTTLS |
| `require-hybrid` | `true` | fail when a host does not accept hybrid ML-KEM |
| `fail-on-legacy` | `false` | fail when a host still accepts TLS 1.0 or 1.1 |
| `node-version` | `24` | Node.js version used to run the check |

GitHub-hosted runners block outbound port 25: check mail servers from a self-hosted runner.

## Library

```js
const { check } = require('pqc-tls-check');
const r = await check({ host: 'www.example.com' });             // or { host, port, starttls: 'smtp' }
console.log(r.pq_kex.status, r.tls.group, r.legacy_protocols.status, r.cert.key_type);
```

## Used for

The [European ML-KEM barometer](https://www.cryptagion.io/resources/eu-ml-kem-barometer) and
the [study of e-mail encryption in Europe](https://www.cryptagion.io/resources/eu-email-tls-2026)
use this code, on the same sample of 380 large European organisations. Anyone can rerun them.

## About

Made by [CRYPTAGION](https://www.cryptagion.io) (KOR IT SAS, Bordeaux, France), the
cryptographic inventory for post-quantum migration. TLS is one layer; your code, certificates,
keys and dependencies are the rest: [cryptographic inventory](https://www.cryptagion.io/).

To cite it, use "Cite this repository" on GitHub (from `CITATION.cff`).

Issues and pull requests are welcome. Please report security problems privately to
security@cryptagion.io.
