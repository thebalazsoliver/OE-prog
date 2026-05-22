#!/usr/bin/env python3

import argparse
import re
import sys
import unittest
from collections import Counter
from datetime import datetime
from urllib.parse import unquote_plus


# Built-in attack signatures used when no external signature database is provided.
DEFAULT_SIGNATURES = [
    "union select",
    "/etc/passwd",
    "../../etc/passwd",
    "<script>",
    "eval(",
    "base64_decode",
    "drop table",
    "' or '1'='1",
    "../",
    "cmd=",
]


# Parses Apache Combined Log Format lines into structured records.
class LogParser:
    """Parse Apache Combined Log Format lines into fields."""

    LINE_PATTERN = re.compile(
        r'(?P<ip>\S+) '
        r'\S+ \S+ '
        r'\[(?P<time>[^\]]+)\] '
        r'"(?P<method>\S+) '
        r'(?P<uri>\S+) '
        r'[^\"]*" '
        r'(?P<status>\d{3}) '
        r'(?P<size>\S+)'
    )

    TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

    def parse_line(self, line):
        """Return a parsed log record, or None if the line is invalid."""
        match = self.LINE_PATTERN.match(line)
        if match is None:
            return None

        raw = match.groupdict()

        if "?" in raw["uri"]:
            path, query = raw["uri"].split("?", 1)
        else:
            path, query = raw["uri"], ""

        try:
            timestamp = datetime.strptime(raw["time"], self.TIME_FORMAT)
        except ValueError:
            timestamp = None

        return {
            "ip": raw["ip"],
            "timestamp": timestamp,
            "method": raw["method"],
            "uri": raw["uri"],
            "path": path,
            "query": query,
            "status": int(raw["status"]),
            "size": int(raw["size"]) if raw["size"].isdigit() else 0,
        }


# Stores attack signatures and checks whether normalized URIs contain them.
class SignatureEngine:
    """Store attack signatures and search for them in URIs."""

    def __init__(self, signatures):
        self.signatures = [s.lower() for s in signatures if s.strip()]

    def scan(self, uri):
        """Return all signatures found in the URI after normalization."""
        target = unquote_plus(uri).lower()
        return [sig for sig in self.signatures if sig in target]


# Loads one attack signature per line; empty lines and comment lines are ignored.
def load_signatures(path):
    """Load attack signatures from a plaintext file."""
    signatures = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                signatures.append(line)
    return signatures


# Streams a file line by line to keep memory usage low for large logs.
def read_lines(path):
    """Yield file lines one by one without loading the whole file into memory."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line.rstrip("\n")


# Runs the main log analysis: parsing, statistics, signature matches, and burst detection.
def analyze(log_path, engine, burst_threshold):
    """Analyze the log file and return collected statistics."""
    parser = LogParser()

    total_lines = 0
    malformed_lines = 0
    threats_found = 0

    ip_counter = Counter()
    status_counter = Counter()
    uri_counter = Counter()
    attacker_counter = Counter()
    per_second = Counter()

    for line_number, line in enumerate(read_lines(log_path), start=1):
        if not line.strip():
            continue

        total_lines += 1
        record = parser.parse_line(line)

        if record is None:
            malformed_lines += 1
            print("[WARN] Skipping malformed line %d" % line_number, file=sys.stderr)
            continue

        ip_counter[record["ip"]] += 1
        status_counter["%dxx" % (record["status"] // 100)] += 1
        uri_counter[record["path"]] += 1

        if record["timestamp"] is not None:
            second = record["timestamp"].replace(microsecond=0)
            per_second[(record["ip"], second)] += 1

        matches = engine.scan(record["uri"])
        if matches:
            threats_found += 1
            attacker_counter[record["ip"]] += 1
            print(
                "THREAT %s %s -> %s"
                % (record["ip"], record["uri"], ", ".join(matches))
            )

    bursts = [
        (ip, second, count)
        for (ip, second), count in per_second.items()
        if count > burst_threshold
    ]

    return {
        "total_lines": total_lines,
        "malformed_lines": malformed_lines,
        "threats_found": threats_found,
        "ip_counter": ip_counter,
        "status_counter": status_counter,
        "uri_counter": uri_counter,
        "attacker_counter": attacker_counter,
        "bursts": bursts,
    }


# Prints a human-readable analysis summary to stderr.
def print_summary(stats, burst_threshold):
    """Print a readable summary of the analysis results."""
    err = sys.stderr
    print("", file=err)
    print("===== ANALYSIS SUMMARY =====", file=err)
    print("Total lines processed : %d" % stats["total_lines"], file=err)
    print("Malformed lines       : %d" % stats["malformed_lines"], file=err)
    print("Threats found         : %d" % stats["threats_found"], file=err)

    print("\nHTTP status codes:", file=err)
    for group, count in sorted(stats["status_counter"].items()):
        print("  %s: %d" % (group, count), file=err)

    print("\nTop 3 attacker IPs:", file=err)
    if stats["attacker_counter"]:
        for ip, count in stats["attacker_counter"].most_common(3):
            print("  %s (%d threats)" % (ip, count), file=err)
    else:
        print("  (none)", file=err)

    print("\nTop 10 requested URIs:", file=err)
    for path, count in stats["uri_counter"].most_common(10):
        print("  %6d  %s" % (count, path), file=err)

    if stats["bursts"]:
        print(
            "\nBurst alerts (more than %d requests/second from one IP):"
            % burst_threshold,
            file=err,
        )
        for ip, second, count in stats["bursts"]:
            print("  %s at %s: %d requests in one second" % (ip, second, count), file=err)

    print("============================", file=err)


# Handles command-line arguments, signature loading, analysis execution, and exit codes.
def main(argv=None):
    """Run the command-line application and return its exit code."""
    arg_parser = argparse.ArgumentParser(
        description="Apache2 access log security analyzer."
    )
    arg_parser.add_argument(
        "--file",
        required=True,
        help="Path to the Apache access log file.",
    )
    arg_parser.add_argument(
        "--database",
        help=(
            "Path to a plaintext signature database (one pattern per line). "
            "If omitted, a built-in default list is used."
        ),
    )
    arg_parser.add_argument(
        "--burst-threshold",
        type=int,
        default=50,
        help=(
            "Requests per second from a single IP above which a burst alert "
            "is raised (default: 50)."
        ),
    )
    args = arg_parser.parse_args(argv)

    if args.database:
        try:
            signatures = load_signatures(args.database)
        except FileNotFoundError:
            print("[FATAL] Pattern database not found: %s" % args.database, file=sys.stderr)
            return 2
    else:
        signatures = DEFAULT_SIGNATURES
        print(
            "[INFO] No --database given, using built-in default signatures.",
            file=sys.stderr,
        )

    engine = SignatureEngine(signatures)

    try:
        print("[INFO] Analyzing %s ..." % args.file, file=sys.stderr)
        stats = analyze(args.file, engine, args.burst_threshold)
    except FileNotFoundError:
        print("[FATAL] Log file not found: %s" % args.file, file=sys.stderr)
        return 2
    except PermissionError:
        print("[FATAL] Cannot read log file: %s" % args.file, file=sys.stderr)
        return 2

    print_summary(stats, args.burst_threshold)
    return 1 if stats["threats_found"] > 0 else 0


# Unit tests for the parser and signature engine. Run with: --self-test
class AnalyzerTests(unittest.TestCase):
    """Unit tests for parsing and signature detection."""

    def setUp(self):
        self.parser = LogParser()
        self.engine = SignatureEngine(
            ["/etc/passwd", "union select", "<script>", "login.php"]
        )

    def test_tc01_standard_parsing(self):
        """TC-01: fields are parsed correctly and status is an integer."""
        line = (
            '127.0.0.1 - - [12/May/2026:06:00:00 +0200] '
            '"GET /test.php HTTP/1.1" 200 512'
        )
        record = self.parser.parse_line(line)
        self.assertIsNotNone(record)
        self.assertEqual(record["ip"], "127.0.0.1")
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["uri"], "/test.php")
        self.assertEqual(record["status"], 200)
        self.assertIsInstance(record["status"], int)

    def test_tc02_security_match(self):
        """TC-02: the 'UNION SELECT' signature is detected after URL decoding."""
        uri = "/admin?cmd=UNION+SELECT+null,user"
        self.assertTrue(self.engine.scan(uri))

    def test_tc03_multiple_patterns(self):
        """TC-03: multiple attack signatures can be detected in one URI."""
        uri = "/etc/passwd?id=<script>alert(1)</script>"
        matches = self.engine.scan(uri)
        self.assertIn("/etc/passwd", matches)
        self.assertIn("<script>", matches)

    def test_tc04_case_insensitive(self):
        """TC-04: signature matching is case-insensitive."""
        uri = "/LOGIN.PHP"
        self.assertIn("login.php", self.engine.scan(uri))

    def test_tc05_malformed_line(self):
        """TC-05: invalid or empty lines return None instead of crashing."""
        self.assertIsNone(self.parser.parse_line("this is not a log line"))
        self.assertIsNone(self.parser.parse_line(""))


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.argv = [sys.argv[0]]
        unittest.main()
    else:
        sys.exit(main())
