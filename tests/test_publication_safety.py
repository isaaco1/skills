import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile
from tools.publication_safety import Scanner, text_rules, MAX_BYTES

class TestGuard(unittest.TestCase):
    def scan(self, data, name="example.txt", terms=()):
        s = Scanner(terms)
        s.file(name, len(data), lambda: data)
        return {rule for _, rule, _ in s.findings}

    def test_synthetic_allowed(self):
        self.assertFalse(self.scan(b"Demo user: person" + b"@" + b"example.com"))

    def test_email(self):
        self.assertIn("email", self.scan(b"person" + b"@" + b"not-real.test"))

    def test_phone(self):
        self.assertIn("phone", self.scan(b"07123" + b" 456789"))

    def test_postcode(self):
        self.assertIn("uk-postcode", self.scan(b"AB12" + b" 3CD"))

    def test_private_terms(self):
        self.assertIn("private-reference", self.scan(b"Example Internal Client", terms=["internal client"]))

    def test_secrets(self):
        self.assertIn("known-token", self.scan(b"gh" + b"p_" + b"X" * 36))
        self.assertIn("private-key", self.scan(b"-----BEGIN " + b"PRIVATE KEY-----"))
        self.assertIn("credential-assignment", self.scan(b"api_" + b"key = '" + b"testvalue" + b"'"))

    def test_file_types_and_binary(self):
        self.assertIn("unapproved-file-type", self.scan(b"test", "example.pdf"))
        self.assertIn("non-utf8-or-binary", self.scan(b"\x00test"))
        self.assertIn("private-directory", self.scan(b"test", "private/example.txt"))

    def test_path_contents(self):
        self.assertIn("path-email", self.scan(b"test", "person" + "@" + "not-real.test.txt"))

    def test_zip(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("SKILL.md", "Synthetic example")
                z.writestr("../escape.txt", "Unsafe")
            s = Scanner()
            s.archive(p)
            self.assertIn("unsafe-path", {r for _, r, _ in s.findings})

    def test_oversized(self):
        s = Scanner()
        s.file("example.txt", MAX_BYTES + 1, lambda: self.fail("Read oversized file"))
        self.assertIn("file-too-large", {r for _, r, _ in s.findings})

    def test_staged_and_deleted_history(self):
        old = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            try:
                os.chdir(d)
                def git(*args):
                    subprocess.run(["git", *args], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, check=True)
                git("init")
                git("config", "user.name", "Test")
                git("config", "user.email", "test" + "@" + "example.com")
                p = Path("sample.txt")
                p.write_text("person" + "@" + "not-real.test")
                git("add", ".")
                s = Scanner()
                s.staged()
                self.assertIn("email", {r for _, r, _ in s.findings})
                git("commit", "-m", "Initial synthetic fixture")
                git("rm", "sample.txt")
                git("commit", "-m", "Remove fixture")
                s = Scanner()
                s.staged()
                self.assertFalse(s.findings)
                s.history(["HEAD"])
                self.assertIn("email", {r for _, r, _ in s.findings})
            finally:
                os.chdir(old)

if __name__ == "__main__":
    unittest.main()
