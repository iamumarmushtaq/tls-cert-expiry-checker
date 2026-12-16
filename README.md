# tls-cert-expiry-checker

[![CI](https://github.com/iamumarmushtaq/tls-cert-expiry-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/tls-cert-expiry-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/tls-cert-expiry-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/tls-cert-expiry-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Show when local TLS certificates expire and whether they cover a hostname, with no third-party packages.**

Reads certificate files on disk: PEM, PEM bundles with a whole chain, and DER `.cer`/`.der` files, decoded with the OpenSSL that already ships inside CPython. For each certificate it shows the subject, issuer, SANs, serial, validity window and days left, marks it EXPIRED, EXPIRING, NOT YET VALID or OK, spots self-signed ones, and with `--host` checks the name against the SANs using real wildcard rules. Run it from cron or CI before a certificate expires at 3 a.m.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 tls_cert_expiry_checker.py examples/certs --now 2026-12-16
```

More ways to use it:

```bash
python3 tls_cert_expiry_checker.py /etc/ssl/mysite/                 # every .pem/.crt/.cer/.der in a folder
python3 tls_cert_expiry_checker.py fullchain.pem --host www.mysite.example
python3 tls_cert_expiry_checker.py certs/ --warn-days 14 --brief    # one line per certificate
python3 tls_cert_expiry_checker.py --remote mysite.example:443      # one handshake, your own server only
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/tls-cert-expiry-checker` and run `tls-cert-expiry-checker`.

## Sample output

```console
$ python3 tls_cert_expiry_checker.py examples/certs --now 2026-12-16
6 certificates, checked at 2026-12-16 00:00 UTC, warning under 30 days

[EXPIRED] old.example.org  expired 16 days ago
  file        examples/certs/old.example.org.cer (DER)
  issuer      Demo Internal Root CA (Example Lab)
  SANs        old.example.org, www.old.example.org
  serial      1003
  valid       2025-11-01 00:00 UTC -> 2026-11-30 00:00 UTC

[EXPIRING] api.example.com  14 days left
  file        examples/certs/api.example.com.crt (PEM)
  issuer      Demo Internal Root CA (Example Lab)
  SANs        api.example.com
  serial      1002
  valid       2026-09-20 00:00 UTC -> 2026-12-30 12:00 UTC

[NOT YET VALID] staging.example.com  starts in 25 days
  file        examples/certs/staging.example.com.crt (PEM)
  issuer      staging.example.com (Example Lab)  [self-signed]
  SANs        staging.example.com, IP 192.0.2.80
  serial      1005
  valid       2027-01-10 00:00 UTC -> 2028-01-10 00:00 UTC

[OK] *.example.net  167 days left
  file        examples/certs/wildcard.example.net-chain.crt #1/2 (PEM)
  issuer      Demo Internal Root CA (Example Lab)
  SANs        *.example.net, example.net
  serial      1004
  valid       2026-06-01 00:00 UTC -> 2027-06-01 00:00 UTC

[OK] intranet.example.com  381 days left
  file        examples/certs/intranet.example.com.crt (PEM)
  issuer      intranet.example.com (Example Lab)  [self-signed]
  SANs        intranet.example.com, www.intranet.example.com
  serial      1001
  valid       2026-01-01 00:00 UTC -> 2028-01-01 00:00 UTC

[OK] Demo Internal Root CA  2938 days left
  file        examples/certs/wildcard.example.net-chain.crt #2/2 (PEM)
  issuer      Demo Internal Root CA (Example Lab)  [self-signed]
  SANs        none
  serial      1000
  valid       2025-01-01 00:00 UTC -> 2035-01-01 00:00 UTC

Summary: 1 expired, 1 expiring, 1 not yet valid, 3 ok
```

```console
$ python3 tls_cert_expiry_checker.py examples/certs/wildcard.example.net-chain.crt --host shop.example.net --now 2026-12-16
2 certificates, checked at 2026-12-16 00:00 UTC, warning under 30 days

[OK] *.example.net  167 days left
  file        examples/certs/wildcard.example.net-chain.crt #1/2 (PEM)
  issuer      Demo Internal Root CA (Example Lab)
  SANs        *.example.net, example.net
  serial      1004
  valid       2026-06-01 00:00 UTC -> 2027-06-01 00:00 UTC
  host        shop.example.net matches *.example.net

[OK] Demo Internal Root CA  2938 days left
  file        examples/certs/wildcard.example.net-chain.crt #2/2 (PEM)
  issuer      Demo Internal Root CA (Example Lab)  [self-signed]
  SANs        none
  serial      1000
  valid       2025-01-01 00:00 UTC -> 2035-01-01 00:00 UTC

Summary: 2 ok
```

## What it checks

- `EXPIRED`: past `notAfter`. `NOT YET VALID`: before `notBefore`. `EXPIRING`: fewer than `--warn-days` days left (default 30)
- Self-signed: subject and issuer are the same
- `--host`: the name must match a DNS SAN or IP SAN of the first (leaf) certificate in each file. A wildcard covers exactly one label, so `*.example.net` covers `shop.example.net` but not `example.net` or `a.b.example.net`. The CN is used only when there are no DNS SANs
- `--now` pins the date (ISO, UTC) so results are reproducible in tests and audits
- `--remote` does one TLS handshake, reads the certificate, and says whether the system trust store verifies the chain

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Every certificate is valid for more than `--warn-days` and every host matches |
| `1` | A certificate is expired, expiring or not yet valid, or a host does not match |
| `2` | No readable certificate, a bad path, a bad `--now`, or a failed `--remote` connection |

## Scope

Reads certificate files on your machine and sends nothing over the network. The only network use is `--remote`, which makes one TLS handshake and sends no data: use it only on servers you own or run. The example certificates were made for this repo with `openssl` and their private keys were deleted. They use reserved example domains and an RFC 5737 IP.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
