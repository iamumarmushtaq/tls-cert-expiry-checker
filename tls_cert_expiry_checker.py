"""tls-cert-expiry-checker: show when local TLS certificates expire and whether they cover a hostname."""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import tempfile
from datetime import datetime, timezone

__version__ = "0.1.0"

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert"}
PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.S)
RANK = {"EXPIRED": 0, "EXPIRING": 1, "NOT YET VALID": 2, "OK": 3}


class CertError(Exception):
    pass


# ---------------------------------------------------------------- decoding
def decode_pem(pem: str) -> dict:
    """Decode one PEM certificate with CPython's own OpenSSL binding (no third-party packages)."""
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        raise CertError("this Python build has no ssl._ssl._test_decode_cert, so certificates cannot be "
                        "decoded without extra packages; try the python.org or distro CPython build")
    fd, name = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(pem)
        return decoder(name)
    except (ssl.SSLError, ValueError) as exc:
        raise CertError(f"not a valid certificate ({exc})") from None
    finally:
        os.unlink(name)


def load_file(path: str) -> tuple[list[dict], str]:
    """All certificates in a file: one or more PEM blocks, or a single DER certificate."""
    with open(path, "rb") as fh:
        data = fh.read()
    text = data.decode("ascii", errors="replace")
    blocks = PEM_BLOCK.findall(text)
    if blocks:
        return [decode_pem(b + "\n") for b in blocks], "PEM"
    if "-----BEGIN" in text:
        raise CertError("PEM file with no certificate in it")
    if data[:1] != b"\x30":
        raise CertError("neither PEM nor DER")
    return [decode_pem(ssl.DER_cert_to_PEM_cert(data))], "DER"


def _names(rdns) -> dict:
    out: dict = {}
    for rdn in rdns or ():
        for key, value in rdn:
            out.setdefault(key, value)
    return out


def _time(text: str) -> datetime:
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), timezone.utc)


# ---------------------------------------------------------------- checks
def host_matches(host: str, cert: dict) -> tuple[bool, str | None]:
    """RFC 6125 style: SAN DNS names (a leftmost-label wildcard covers exactly one label) and SAN IPs.
    The subject CN is only used when the certificate has no DNS SANs at all."""
    host = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    sans = cert["sans"]
    if ip is not None:
        for kind, value in sans:
            if kind == "IP Address":
                try:
                    if ipaddress.ip_address(value.strip()) == ip:
                        return True, value
                except ValueError:
                    pass
        return False, None
    dns = [v for k, v in sans if k == "DNS"] or ([cert["subject_cn"]] if cert["subject_cn"] else [])
    for name in dns:
        if _dns_match(host, name.lower().rstrip(".")):
            return True, name
    return False, None


def _dns_match(host: str, pattern: str) -> bool:
    if "*" not in pattern:
        return host == pattern
    p_first, _, p_rest = pattern.partition(".")
    h_first, _, h_rest = host.partition(".")
    if "*" in p_rest or p_rest.count(".") < 1 or not h_first or h_rest != p_rest:
        return False
    rx = "^" + re.escape(p_first).replace(r"\*", "[^.]*") + "$"
    return bool(re.match(rx, h_first))


def summarise(raw: dict, now: datetime, warn_days: int) -> dict:
    subject, issuer = _names(raw.get("subject")), _names(raw.get("issuer"))
    not_before, not_after = _time(raw["notBefore"]), _time(raw["notAfter"])
    days_left = int((not_after - now).total_seconds() // 86400)
    if now < not_before:
        status = "NOT YET VALID"
    elif now >= not_after:
        status = "EXPIRED"
    elif days_left < warn_days:
        status = "EXPIRING"
    else:
        status = "OK"
    return {
        "status": status,
        "subject_cn": subject.get("commonName", ""),
        "subject_o": subject.get("organizationName", ""),
        "issuer_cn": issuer.get("commonName", ""),
        "issuer_o": issuer.get("organizationName", ""),
        "self_signed": raw.get("subject") == raw.get("issuer"),
        "sans": [list(s) for s in raw.get("subjectAltName", ())],
        "serial": raw.get("serialNumber", ""),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": days_left,
        "days_until_valid": math.ceil((not_before - now).total_seconds() / 86400) if now < not_before else 0,
    }


def collect(paths: list[str]) -> list[str]:
    files = []
    for p in paths:
        if os.path.isdir(p):
            for dirpath, dirs, names in os.walk(p):
                dirs.sort()
                files += [os.path.join(dirpath, n) for n in sorted(names) if os.path.splitext(n)[1].lower() in CERT_EXT]
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise CertError(f"{p}: no such file or folder")
    return files


def check(paths: list[str], now: datetime, warn_days: int = 30, host: str | None = None) -> dict:
    certs, errors = [], []
    for path in collect(paths):
        try:
            raws, fmt = load_file(path)
        except (OSError, CertError) as exc:
            errors.append({"file": path, "error": str(exc)})
            continue
        for i, raw in enumerate(raws):
            c = summarise(raw, now, warn_days)
            c.update(file=path, format=fmt, index=i + 1, of=len(raws))
            if host and i == 0:  # the leaf is the first certificate in a file
                ok, by = host_matches(host, c)
                c["host"] = {"name": host, "match": ok, "matched_by": by}
            certs.append(c)
    certs.sort(key=lambda c: (RANK[c["status"]], c["days_left"]))
    return {"checked_at": now.isoformat(), "warn_days": warn_days, "certificates": certs, "errors": errors}


def fetch_remote(target: str, timeout: float = 10.0) -> tuple[str, dict]:
    """One TLS handshake to a host you own; returns (pem, verification info). Never sends application data."""
    host, _, port_s = target.partition(":")
    port = int(port_s or 443)
    info: dict = {"verified": True, "error": None}
    der = None
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
            break
        except ssl.SSLCertVerificationError as exc:
            info = {"verified": False, "error": exc.verify_message or str(exc)}
    if not der:
        raise CertError(f"{target}: server sent no certificate")
    return ssl.DER_cert_to_PEM_cert(der), info


# ---------------------------------------------------------------- output
def _day(iso: str) -> str:
    return iso[:16].replace("T", " ") + " UTC"


def render(rep: dict, brief: bool = False) -> str:
    certs = rep["certificates"]
    out = [f"{len(certs)} certificate{'' if len(certs) == 1 else 's'}, checked at {_day(rep['checked_at'])}, warning under {rep['warn_days']} days"]
    for c in certs:
        where = c["file"] + (f" #{c['index']}/{c['of']}" if c["of"] > 1 else "")
        if c["status"] == "EXPIRED":
            left = f"expired {-c['days_left']} days ago"
        elif c["status"] == "NOT YET VALID":
            left = f"starts in {c['days_until_valid']} days"
        else:
            left = f"{c['days_left']} days left"
        issuer = "self-signed" if c["self_signed"] else c["issuer_cn"]
        if brief:
            hv = ("  [host ok]" if c["host"]["match"] else "  [host MISMATCH]") if "host" in c else ""
            out.append(f"  {c['status']:<13} {left:<22} {c['subject_cn'][:28]:<28} {issuer[:24]:<24} {where}{hv}")
            continue
        out.append(f"\n[{c['status']}] {c['subject_cn'] or '(no CN)'}  {left}")
        out.append(f"  file        {where} ({c['format']})")
        org = f" ({c['issuer_o']})" if c["issuer_o"] else ""
        out.append(f"  issuer      {c['issuer_cn']}{org}" + ("  [self-signed]" if c["self_signed"] else ""))
        sans = ", ".join(v if k == "DNS" else f"IP {v}" for k, v in c["sans"])
        out.append(f"  SANs        {sans or 'none'}")
        out.append(f"  serial      {c['serial']}")
        out.append(f"  valid       {_day(c['not_before'])} -> {_day(c['not_after'])}")
        if "host" in c:
            h = c["host"]
            verdict = f"matches {h['matched_by']}" if h["match"] else "DOES NOT MATCH any name on this certificate"
            out.append(f"  host        {h['name']} {verdict}")
        if "remote" in c:
            r = c["remote"]
            out.append("  chain       " + ("verified by the system trust store" if r["verified"]
                                          else f"NOT verified: {r['error']}"))
    for e in rep["errors"]:
        out.append(f"\n[ERROR] {e['file']}: {e['error']}")
    counts = {s: sum(1 for c in certs if c["status"] == s) for s in RANK}
    summary = ", ".join(f"{n} {s.lower()}" for s, n in counts.items() if n)
    mism = sum(1 for c in certs if "host" in c and not c["host"]["match"])
    out.append(f"\nSummary: {summary or 'no certificates'}" + (f", {mism} host mismatch" if mism else ""))
    return "\n".join(out)


def parse_now(text: str | None) -> datetime:
    if not text:
        return datetime.now(timezone.utc)
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tls-cert-expiry-checker", description=__doc__)
    p.add_argument("paths", nargs="*", help="certificate files (.pem .crt .cer .der) or folders of them")
    p.add_argument("--now", help="check as of this ISO date or time, UTC (default: now)")
    p.add_argument("--warn-days", type=int, default=30, help="EXPIRING when fewer days are left (default 30)")
    p.add_argument("--host", help="check that this hostname or IP is covered by the first cert in each file")
    p.add_argument("--remote", action="append", default=[], metavar="HOST[:PORT]",
                   help="also fetch the certificate from a server YOU own with one TLS handshake")
    p.add_argument("--brief", action="store_true", help="one line per certificate")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if not a.paths and not a.remote:
        p.print_usage(sys.stderr)
        print("tls-cert-expiry-checker: give at least one certificate path or --remote", file=sys.stderr)
        return 2
    try:
        now = parse_now(a.now)
    except ValueError:
        print(f"tls-cert-expiry-checker: --now {a.now!r} is not an ISO date like 2026-12-16", file=sys.stderr)
        return 2
    try:
        rep = check(a.paths, now, a.warn_days, a.host) if a.paths else \
            {"checked_at": now.isoformat(), "warn_days": a.warn_days, "certificates": [], "errors": []}
        for target in a.remote:
            pem, info = fetch_remote(target)
            c = summarise(decode_pem(pem), now, a.warn_days)
            c.update(file=f"remote {target}", format="TLS", index=1, of=1, remote=info)
            ok, by = host_matches(a.host or target.partition(":")[0], c)
            c["host"] = {"name": a.host or target.partition(":")[0], "match": ok, "matched_by": by}
            rep["certificates"].append(c)
    except (CertError, OSError, ValueError) as exc:
        print(f"tls-cert-expiry-checker: {exc}", file=sys.stderr)
        return 2
    if not rep["certificates"] and rep["errors"]:
        for e in rep["errors"]:
            print(f"tls-cert-expiry-checker: {e['file']}: {e['error']}", file=sys.stderr)
        return 2
    if not rep["certificates"]:
        print("tls-cert-expiry-checker: no certificate files found", file=sys.stderr)
        return 2
    print(json.dumps(rep, indent=2) if a.json else render(rep, a.brief))
    bad = any(c["status"] != "OK" or ("host" in c and not c["host"]["match"]) for c in rep["certificates"])
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
