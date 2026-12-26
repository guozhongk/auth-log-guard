import json
import unittest
from pathlib import Path

from auth_log_guard.cli import main
from auth_log_guard.core import build_report, detect_alerts, parse_line, parse_log

SAMPLE = (Path(__file__).parents[1] / "examples" / "auth.log").read_text()


def fail(ts, user, ip):
    return f"Dec 26 {ts} server sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


class ParseTests(unittest.TestCase):
    def test_parse_failed_invalid_user(self):
        e = parse_line(fail("09:01:10", "invalid user admin", "203.0.113.10"), year=2026)
        self.assertEqual((e.kind, e.username, e.ip), ("failed", "admin", "203.0.113.10"))
        self.assertEqual(e.timestamp.year, 2026)

    def test_parse_accepted_publickey_and_ignore_noise(self):
        line = ("Dec 26 09:00:01 server sshd[9]: Accepted publickey for alice "
                "from 198.51.100.23 port 51234 ssh2")
        e = parse_line(line, year=2026)
        self.assertEqual((e.kind, e.method), ("accepted", "publickey"))
        self.assertIsNone(parse_line("Dec 26 09:21:00 server cron[2]: (root) CMD (true)"))

    def test_parse_iso_timestamp(self):
        e = parse_line("2026-12-26T09:01:10 server sshd[1]: Failed password for root "
                       "from 203.0.113.10 port 22 ssh2")
        self.assertEqual(e.timestamp.hour, 9)


class DetectTests(unittest.TestCase):
    def test_sample_log_flags_ip(self):
        events = parse_log(SAMPLE, year=2026)
        alerts = detect_alerts(events, threshold=5, window_seconds=300)
        ip_alerts = [a for a in alerts if a.kind == "ip"]
        self.assertEqual(len(ip_alerts), 1)
        self.assertEqual(ip_alerts[0].key, "203.0.113.10")
        self.assertEqual(ip_alerts[0].count, 6)

    def test_account_attack_across_ips(self):
        text = "\n".join(fail(f"10:0{i}:00", "root", f"203.0.113.{i}") for i in range(5))
        alerts = detect_alerts(parse_log(text, year=2026), threshold=5, window_seconds=600)
        self.assertEqual([a.kind for a in alerts], ["account"])
        self.assertEqual(alerts[0].key, "root")

    def test_window_expiry_no_alert(self):
        text = "\n".join(fail(f"10:{i * 10:02d}:00", "root", "203.0.113.9") for i in range(5))
        self.assertEqual(detect_alerts(parse_log(text, year=2026),
                                       threshold=5, window_seconds=300), [])

    def test_allowlist_suppresses(self):
        events = parse_log(SAMPLE, year=2026)
        self.assertEqual(detect_alerts(events, threshold=5, window_seconds=300,
                                       allow_ips=["203.0.113.10"]), [])

    def test_report_and_suspicious_success(self):
        lines = [fail(f"11:00:{i * 10:02d}", "root", "203.0.113.7") for i in range(5)]
        lines.append("Dec 26 11:01:30 server sshd[2]: Accepted password for root "
                     "from 203.0.113.7 port 22 ssh2")
        report = build_report(parse_log("\n".join(lines), year=2026))
        self.assertEqual(report["failed_logins"], 5)
        self.assertEqual(len(report["suspicious_successes"]), 1)
        json.dumps(report)  # must be JSON-serializable


class CliTests(unittest.TestCase):
    def test_cli_json_and_fail_on_alert(self):
        import contextlib, io
        path = str(Path(__file__).parents[1] / "examples" / "auth.log")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([path, "--format", "json", "--year", "2026", "--fail-on-alert"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(buf.getvalue())["failed_logins"], 7)


if __name__ == "__main__":
    unittest.main()
