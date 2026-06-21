"""
Unit tests for the pure parsing functions.

Run with:  python3 -m unittest discover -s tests -v
"""
import unittest

from log_analysis.parsers import is_valid_ipv4, parse_apache_log, parse_auth_log, parse_ftp_log


class TestIsValidIPv4(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(is_valid_ipv4("198.51.100.23"))

    def test_invalid_text(self):
        self.assertFalse(is_valid_ipv4("not-an-ip"))

    def test_invalid_injection_attempt(self):
        # Defends against malformed/malicious log content reaching a
        # shell command (e.g. "1.2.3.4; rm -rf /").
        self.assertFalse(is_valid_ipv4("1.2.3.4; rm -rf /"))


class TestParseAuthLog(unittest.TestCase):
    def test_counts_failed_attempts_per_ip(self):
        content = (
            'Jun 20 sshd[1]: pam_unix(sshd:auth): authentication failure; rhost=10.0.0.5 user=root\n'
            'Jun 20 sshd[2]: Failed password for root from 10.0.0.5 port 1 ssh2\n'
            'Jun 20 sshd[3]: Failed password for admin from 10.0.0.9 port 2 ssh2\n'
            'Jun 20 sshd[4]: Accepted password for deploy from 10.0.0.1 port 3 ssh2\n'
        )
        counts = parse_auth_log(content)
        self.assertEqual(counts["10.0.0.5"], 2)
        self.assertEqual(counts["10.0.0.9"], 1)
        self.assertNotIn("10.0.0.1", counts)  # accepted login, not a failure


class TestParseApacheLog(unittest.TestCase):
    def test_flags_suspicious_paths(self):
        content = (
            '198.51.100.1 - - "GET /admin/login.php HTTP/1.1" 404 1\n'
            '203.0.113.10 - - "GET /healthcheck HTTP/1.1" 200 1\n'
            '198.51.100.1 - - "GET /index.html HTTP/1.1" 200 1\n'
        )
        counts = parse_apache_log(content, web_server_ip="203.0.113.10")
        self.assertIn("198.51.100.1", counts)
        self.assertNotIn("203.0.113.10", counts)  # excluded as own server IP


class TestParseFtpLog(unittest.TestCase):
    def test_counts_fail_logins(self):
        content = (
            'pid [anonymous] FAIL LOGIN: Client "192.0.2.150"\n'
            'pid [admin] FAIL LOGIN: Client "192.0.2.150"\n'
            'pid [deploy] OK LOGIN: Client "203.0.113.5"\n'
        )
        counts = parse_ftp_log(content)
        self.assertEqual(counts["192.0.2.150"], 2)
        self.assertNotIn("203.0.113.5", counts)


if __name__ == "__main__":
    unittest.main()
