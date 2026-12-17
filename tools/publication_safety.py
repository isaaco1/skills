#!/usr/bin/env python3
"""Conservative, local publication guard. Findings never print matched values."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import zipfile

MAX_BYTES = 1024 * 1024
MAX_ZIP_FILES = 2000
MAX_ZIP_BYTES = 50 * 1024 * 1024
TEXT_EXTS = {
    ".py", ".md", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".csv", ".tsv", ".sh", ".ps1", ".bat", ".js", ".ts",
    ".jsx", ".tsx", ".css", ".html", ".xml", ".sql", ".rst",
}
TEXT_NAMES = {"LICENSE", "NOTICE", "README", "Makefile", ".gitignore",
              ".gitattributes", "pre-commit", "pre-push"}
PRIVATE_DIRS = {"private", "inputs", "outputs", "logs", ".git", "__pycache__"}
RULES = {
    "email": re.compile(r"(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    "phone": re.compile(r"(?<!\w)(?:\+\d{1,3}(?:[ .()-]*\d){7,12}|0(?:[ .()-]*\d){10})(?!\w)"),
    "uk-postcode": re.compile(r"(?i)\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}\b"),
    "uk-national-insurance": re.compile(r"\b[A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "known-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{25,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{24,}|xox[baprs]-[A-Za-z0-9-]{15,})\b"),
    "credential-assignment": re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*['\x22][^'\x22\s]{8,}['\x22]"),
}
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
PUBLIC_EXAMPLE_DOMAINS = {"example.com", "example.net", "example.org"}
PLACEHOLDER_VALUES = {"changeme", "placeholder", "your_api_key", "your_token", "your_password"}

def luhn(number):
    digits = [int(x) for x in number if x.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    return sum((2 * d - 9 if d > 4 else 2 * d) if i % 2 else d
               for i, d in enumerate(reversed(digits))) % 10 == 0

def text_rules(text, terms):
    for rule, pattern in RULES.items():
        for match in pattern.finditer(text):
            if rule == "email" and match.group().rsplit("@", 1)[1].lower() in PUBLIC_EXAMPLE_DOMAINS:
                continue
            if rule == "credential-assignment" and match.group().split(match.group()[-1])[-2].casefold() in PLACEHOLDER_VALUES:
                continue
            yield rule, text.count("\n", 0, match.start()) + 1
    for match in CARD.finditer(text):
        if luhn(match.group()):
            yield "possible-payment-card", text.count("\n", 0, match.start()) + 1
    folded = text.casefold()
    for term in terms:
        if term.casefold() in folded:
            yield "private-reference", None

def path_rules(name):
    p = PurePosixPath(name)
    if (p.is_absolute() or ".." in p.parts or "\\" in name
            or re.match(r"^[A-Za-z]:", name) or not p.parts):
        yield "unsafe-path"
    if any(part.casefold() in PRIVATE_DIRS for part in p.parts[:-1]):
        yield "private-directory"
    if p.name not in TEXT_NAMES and p.suffix.lower() not in TEXT_EXTS:
        yield "unapproved-file-type"
    if p.name == ".env" or p.name.startswith(".env.") or p.name.endswith((".local.json", ".local.yaml", ".local.yml")):
        yield "local-configuration"

class Scanner:
    def __init__(self, terms=(), show_paths=False):
        self.terms = terms
        self.show_paths = show_paths
        self.findings = set()
        self.seen = set()

    def add(self, name, rule, line=None):
        self.findings.add((name, rule, line or 0))

    def file(self, name, size, read, identity=None, mode="100644"):
        key = (name, identity)
        if identity is not None and key in self.seen:
            return
        self.seen.add(key)
        for rule in path_rules(name):
            self.add(name, rule)
        for rule, _ in text_rules(name, self.terms):
            self.add(name, "path-" + rule)
        if mode not in {"100644", "100755"}:
            self.add(name, "non-regular-file")
            return
        if size > MAX_BYTES:
            self.add(name, "file-too-large")
            return
        data = read()
        if len(data) != size:
            self.add(name, "size-mismatch")
            return
        try:
            text = data.decode("utf-8-sig")
        except UnicodeError:
            self.add(name, "non-utf8-or-binary")
            return
        if "\0" in text:
            self.add(name, "non-utf8-or-binary")
            return
        for rule, line in text_rules(text, self.terms):
            self.add(name, rule, line)

    def git_blob(self, name, sha, mode):
        if mode not in {"100644", "100755"}:
            self.file(name, 0, lambda: b"", sha, mode)
            return
        if (name, sha) in self.seen:
            return
        size = int(git("cat-file", "-s", sha))
        self.file(name, size, lambda: git("cat-file", "blob", sha), sha, mode)

    def staged(self):
        for entry in git("ls-files", "--stage", "-z").split(b"\0"):
            if not entry:
                continue
            header, name = entry.split(b"\t", 1)
            mode, sha, stage = header.decode().split()
            name = os.fsdecode(name)
            if stage != "0":
                self.add(name, "unmerged-index")
            else:
                self.git_blob(name, sha, mode)

    def history(self, refs):
        commits = git("rev-list", *(refs or ["--all"])).decode().splitlines()
        for commit in commits:
            for entry in git("ls-tree", "-r", "-z", commit).split(b"\0"):
                if entry:
                    header, name = entry.split(b"\t", 1)
                    mode, _, sha = header.decode().split()
                    self.git_blob(os.fsdecode(name), sha, mode)
            message = git("show", "-s", "--format=%B", commit).decode("utf-8", errors="replace")
            for rule, line in text_rules(message, self.terms):
                self.add("commit:" + commit, "message-" + rule, line)

    def archive(self, path):
        with zipfile.ZipFile(path) as z:
            items = z.infolist()
            if len(items) > MAX_ZIP_FILES or sum(i.file_size for i in items) > MAX_ZIP_BYTES:
                self.add("archive", "archive-size-limit")
                return
            seen_names = set()
            for info in items:
                name = info.filename.rstrip("/")
                folded = name.casefold()
                if folded in seen_names:
                    self.add(name, "duplicate-archive-path")
                seen_names.add(folded)
                if info.is_dir():
                    if "unsafe-path" in path_rules(name):
                        self.add(name, "unsafe-path")
                    continue
                mode = (info.external_attr >> 16) & 0o170000
                regular = mode in (0, 0o100000)
                self.file(name, info.file_size, lambda: z.read(info),
                          mode="100644" if regular else "120000")

    def report(self):
        for name, rule, line in sorted(self.findings):
            locator = repr(name) if self.show_paths else hashlib.sha256(os.fsencode(name)).hexdigest()[:12]
            print(f"BLOCK {rule} file={locator}" + (f" line={line}" if line else ""))
        print(f"Publication safety: {len(self.findings)} finding(s).")
        return int(bool(self.findings))

def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("--staged", action="store_true", help="Scan the complete Git index")
    target.add_argument("--history", nargs="*", help="Scan all reachable commits (or specified refs)")
    target.add_argument("--zip", type=Path, help="Scan a prospective distribution ZIP")
    p.add_argument("--private-terms", type=Path, default=os.environ.get("PUBLICATION_PRIVATE_TERMS_FILE"),
                   help="External UTF-8 list of private names/terms, one per line")
    p.add_argument("--show-paths", action="store_true", help="Local diagnostics only: reveal paths")
    a = p.parse_args(argv)
    try:
        terms = []
        if a.private_terms:
            terms = [line.strip() for line in Path(a.private_terms).read_text(encoding="utf-8-sig").splitlines()
                     if line.strip() and not line.lstrip().startswith("#")]
        s = Scanner(terms, a.show_paths)
        if a.staged:
            s.staged()
        elif a.history is not None:
            s.history(a.history)
        else:
            s.archive(a.zip)
        return s.report()
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.CalledProcessError):
        print("Publication safety: scan could not complete; publication blocked.")
        return 2

if __name__ == "__main__":
    sys.exit(main())
