# auth-log-guard

> 中文简介：解析 OpenSSH 的 `auth.log`，用滑动窗口检测单 IP / 单账号的 SSH
> 暴力破解尝试，输出文本或 JSON 报告。纯 Python 标准库，零依赖，偏防御与安全运营场景。

A small, dependency-free defensive tool that parses OpenSSH authentication
logs (`/var/log/auth.log` on Debian/Ubuntu, `/var/log/secure` on RHEL-family)
and flags brute-force patterns with a sliding-window detector:

- **Per-IP detection** — many failures from one source address.
- **Per-account detection** — many failures against one username, even when
  they come from different IPs (distributed guessing).
- **Suspicious successes** — an accepted login from an IP that had just
  produced a burst of failures.
- Allowlist for known IPs / service accounts, configurable threshold and
  window, text or JSON output, and a `--fail-on-alert` exit code for
  cron jobs and CI checks.

It only *reads* logs you already own. It does not block traffic — pair it
with fail2ban, your firewall, or your SIEM if you want enforcement.

## Quick start

Requires Python 3.10+. No third-party packages.

```bash
git clone https://github.com/guozhongk/auth-log-guard.git
cd auth-log-guard
PYTHONPATH=src python -m auth_log_guard examples/auth.log --year 2026
```

Or install it:

```bash
pip install .
auth-log-guard /var/log/auth.log --threshold 5 --window 300
```

## Usage

```text
auth-log-guard LOGFILE [--threshold N] [--window SECONDS]
               [--allowlist IP,IP] [--allow-user USER,USER]
               [--year YYYY] [--format text|json] [--fail-on-alert]
```

Examples:

```bash
# JSON report, stricter threshold
auth-log-guard /var/log/auth.log --threshold 3 --window 600 --format json

# Exclude the office NAT and a backup service account
auth-log-guard /var/log/auth.log --allowlist 198.51.100.23 --allow-user backup

# Read from stdin (e.g. journalctl output you saved yourself)
cat auth.log | auth-log-guard - --fail-on-alert
```

Sample output (from `examples/auth.log`, which uses documentation-only
TEST-NET addresses):

```text
SSH auth log report
===================
Events parsed : 9
Failed logins : 7
Accepted      : 2
...
Alerts (>= 5 failures within 300s): 1
  [ip] 203.0.113.10: 6 failures ...
```

## How detection works

Failures are grouped by source IP and by username. For each group a sliding
window finds the densest burst; if that burst reaches `--threshold` within
`--window` seconds, one alert is emitted for the group with the window
bounds, the usernames tried, and the IPs involved. Syslog timestamps carry
no year, so `--year` (default: current year) is assumed; ISO-8601 timestamps
are also accepted.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Limitations

- Parses `Failed/Accepted password|publickey` sshd lines; other auth methods
  and log formats (e.g. JSON journal exports) are not handled yet.
- A burst split across log rotation files needs the files concatenated first.
- Detection is threshold-based, not statistical; tune it for your traffic.

## Roadmap

- [ ] `journalctl -u ssh` JSON input
- [ ] Optional fail2ban-style ban-list export (review before applying)
- [ ] Summary of failure reasons (`invalid user`, `maximum authentication attempts`)

## License

MIT — see [LICENSE](LICENSE).
