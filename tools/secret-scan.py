# Modified by Omega Technology Group, Inc, 2026
"""Fail if a commit adds an IP address, a private key, or the server key file.

The documentation address used by tools/allowlist-check.py is the only
address this scan allows, and only in that file. Run from the repo root.
"""

import ipaddress
import re
import subprocess
import sys

DOC_FILE = "tools/allowlist-check.py"
DOC_HOST = ".".join(str(part) for part in (203, 0, 113, 10))

IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
def key_marker(kind):
    return " ".join(("BEGIN", kind, "KEY"))


KEY_MARKERS = (
    key_marker("OPENSSH PRIVATE"),
    key_marker("PRIVATE"),
    key_marker("RSA PRIVATE"),
    key_marker("EC PRIVATE"),
    key_marker("DSA PRIVATE"),
)
PATH_MARKERS = ("id_ed25519",)


def ipv4s(line):
    found = []
    for match in IPV4.findall(line):
        try:
            ipaddress.IPv4Address(match)
        except ipaddress.AddressValueError:
            continue
        found.append(match)
    return found


def ipv6s(line):
    found = []
    # Bounded so Rust paths (std::env) are not addresses. A digit is required
    # so a bare "::" separator cannot pass as the unspecified address.
    pattern = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f:]{3,}(?![0-9A-Za-z])")
    for match in pattern.findall(line):
        if match.count(":") < 2 or not any(ch.isdigit() for ch in match):
            continue
        body = match.split("/")[0]
        try:
            ipaddress.IPv6Address(body)
        except ipaddress.AddressValueError:
            continue
        found.append(body)
    return found


def allowed(path, ip):
    normal = path.replace("\\", "/")
    return normal.endswith(DOC_FILE) and ip == DOC_HOST


def scan_line(path, line):
    problems = []
    for marker in KEY_MARKERS:
        if marker in line:
            problems.append(f"{path}: private key marker")
    for ip in ipv4s(line) + ipv6s(line):
        if not allowed(path, ip):
            problems.append(f"{path}: IP address {ip}")
    return problems


def scan_path(path):
    problems = []
    normal = path.replace("\\", "/")
    for marker in PATH_MARKERS:
        if marker in normal:
            problems.append(f"{path}: secret file name")
    return problems


def added_lines(diff_text):
    path = None
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+++ /dev/null"):
            path = None
        elif line.startswith("diff --git "):
            parts = line.split(" ")
            if len(parts) >= 4 and parts[3].startswith("b/"):
                yield parts[3][2:], None
        elif path is not None and line.startswith("+") and not line.startswith("+++"):
            yield path, line[1:]


def base_commit():
    # origin/master is upstream. Computed here so --self-test stays hermetic.
    result = subprocess.run(
        ["git", "merge-base", "HEAD", "origin/master"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit(result.returncode or 1)
    return result.stdout.strip()


def diff_text(base):
    result = subprocess.run(
        ["git", "diff", "-U0", base, "--"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit(result.returncode or 1)
    return result.stdout


def scan_diff(text):
    problems = []
    for path, line in added_lines(text):
        if line is None:
            problems.extend(scan_path(path))
            continue
        problems.extend(scan_line(path, line))
    return problems


def self_test():
    other = ".".join(str(part) for part in (192, 0, 2, 1))
    doc_line = f"+default host {DOC_HOST}\n"
    diff = (
        "diff --git a/tools/allowlist-check.py b/tools/allowlist-check.py\n"
        "+++ b/tools/allowlist-check.py\n"
        f"{doc_line}"
        "diff --git a/src/allowlist.rs b/src/allowlist.rs\n"
        "+++ b/src/allowlist.rs\n"
        f"+let bad = \"{other}\";\n"
        "diff --git a/id_ed25519 b/id_ed25519\n"
        "+++ b/src/note.rs\n"
        "+-----" + key_marker("PRIVATE") + "-----\n"
    )
    problems = scan_diff(diff)
    text = "\n".join(problems)
    if DOC_HOST in text:
        raise SystemExit("self-test: documentation address was flagged")
    if other not in text:
        raise SystemExit("self-test: other address was not flagged")
    if "private key marker" not in text:
        raise SystemExit("self-test: private key was not flagged")
    if "secret file name" not in text:
        raise SystemExit("self-test: key file name was not flagged")
    v6 = ":".join(["2001", "db8", "", "1"])
    v6_problems = scan_line("src/allowlist.rs", f"let ip = \"{v6}\";")
    if not v6_problems:
        raise SystemExit("self-test: IPv6 address was not flagged")


def untracked_files():
    result = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit(result.returncode or 1)
    return [line for line in result.stdout.splitlines() if line]


def main():
    self_test()
    if "--self-test" in sys.argv[1:]:
        print("secret-scan self-test passed")
        return
    problems = scan_diff(diff_text(base_commit()))
    for path in untracked_files():
        if "__pycache__" in path.replace("\\", "/"):
            continue
        problems.extend(scan_path(path))
        with open(path, "rb") as handle:
            raw = handle.read()
        if b"\0" in raw:
            continue
        for line in raw.decode("utf-8", errors="replace").splitlines():
            problems.extend(scan_line(path, line))
    if problems:
        print("secret scan failed:")
        for problem in problems:
            print(problem)
        raise SystemExit(1)
    print("secret scan passed")


if __name__ == "__main__":
    main()
