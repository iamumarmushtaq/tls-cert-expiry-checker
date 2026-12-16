import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import tls_cert_expiry_checker as tcec

CERTS = os.path.join(os.path.dirname(__file__), "..", "examples", "certs")
NOW = tcec.parse_now("2026-12-16")


def cert(name):
    return os.path.join(CERTS, name)


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = tcec.main(argv)
    return code, out.getvalue()


class StatusTests(unittest.TestCase):
    def test_example_folder_statuses(self):
        rep = tcec.check([CERTS], NOW)
        got = [(c["subject_cn"], c["status"], c["days_left"]) for c in rep["certificates"]]
        self.assertEqual(got, [
            ("old.example.org", "EXPIRED", -16),
            ("api.example.com", "EXPIRING", 14),
            ("staging.example.com", "NOT YET VALID", 390),
            ("*.example.net", "OK", 167),
            ("intranet.example.com", "OK", 381),
            ("Demo Internal Root CA", "OK", 2938),
        ])
        self.assertEqual(rep["errors"], [])

    def test_der_bundle_and_self_signed(self):
        rep = tcec.check([cert("old.example.org.cer"), cert("wildcard.example.net-chain.crt")], NOW)
        by_cn = {c["subject_cn"]: c for c in rep["certificates"]}
        self.assertEqual(by_cn["old.example.org"]["format"], "DER")
        self.assertEqual(by_cn["*.example.net"]["of"], 2)
        self.assertFalse(by_cn["*.example.net"]["self_signed"])
        self.assertTrue(by_cn["Demo Internal Root CA"]["self_signed"])
        self.assertEqual(by_cn["old.example.org"]["serial"], "1003")

    def test_warn_days_and_now(self):
        api = cert("api.example.com.crt")
        self.assertEqual(tcec.check([api], NOW, warn_days=10)["certificates"][0]["status"], "OK")
        self.assertEqual(tcec.check([api], tcec.parse_now("2026-12-31"))["certificates"][0]["status"], "EXPIRED")


class HostTests(unittest.TestCase):
    def test_wildcard_and_ip_matching(self):
        wild = tcec.check([cert("wildcard.example.net-chain.crt")], NOW)["certificates"][0]
        self.assertEqual(tcec.host_matches("shop.example.net", wild), (True, "*.example.net"))
        self.assertEqual(tcec.host_matches("example.net", wild), (True, "example.net"))
        self.assertFalse(tcec.host_matches("a.b.example.net", wild)[0])  # one label only
        self.assertFalse(tcec.host_matches("example.com", wild)[0])
        staging = tcec.check([cert("staging.example.com.crt")], NOW)["certificates"][0]
        self.assertTrue(tcec.host_matches("192.0.2.80", staging)[0])
        self.assertFalse(tcec.host_matches("192.0.2.81", staging)[0])
        self.assertFalse(tcec._dns_match("example.com", "*.com"))


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(run([CERTS, "--now", "2026-12-16"])[0], 1)
        code, out = run([cert("wildcard.example.net-chain.crt"), "--host", "shop.example.net", "--now", "2026-12-16"])
        self.assertEqual(code, 0)
        self.assertIn("matches *.example.net", out)
        self.assertEqual(run([cert("intranet.example.com.crt"), "--host", "other.example.com", "--now", "2026-12-16"])[0], 1)
        self.assertEqual(run([CERTS, "--now", "yesterday"])[0], 2)
        self.assertEqual(run([os.path.join(CERTS, "missing.crt")])[0], 2)

    def test_bad_files_and_missing_decoder(self):
        with tempfile.TemporaryDirectory() as d:
            junk = os.path.join(d, "junk.crt")
            with open(junk, "w") as fh:
                fh.write("hello\n")
            rep = tcec.check([d, cert("api.example.com.crt")], NOW)
            self.assertEqual(len(rep["certificates"]), 1)
            self.assertIn("neither PEM nor DER", rep["errors"][0]["error"])
            self.assertEqual(run([junk])[0], 2)
        with mock.patch.object(tcec.ssl, "_ssl", object()):
            with self.assertRaises(tcec.CertError):
                tcec.load_file(cert("api.example.com.crt"))


if __name__ == "__main__":
    unittest.main()
