import ipaddress
import http.server
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
import main


class EthicalLabTests(unittest.TestCase):
    def test_loopback_and_private_targets_are_allowed(self):
        self.assertEqual(main.resolve_authorized_host("localhost"), ["127.0.0.1"])
        self.assertEqual(main.resolve_authorized_host("10.0.0.8"), ["10.0.0.8"])
        self.assertEqual(main.resolve_authorized_host("192.168.1.10"), ["192.168.1.10"])

    def test_public_target_is_rejected(self):
        with self.assertRaises(ValueError):
            main.resolve_authorized_host("8.8.8.8")

    def test_port_parser(self):
        self.assertEqual(main.parse_ports("443,80,443"), [80, 443])
        with self.assertRaises(ValueError):
            main.parse_ports("70000")

    def test_http_audit_does_not_follow_redirects(self):
        requests = []

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://8.8.8.8/")
                self.end_headers()

            def log_message(self, _format, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            result = main.audit_http(f"http://127.0.0.1:{server.server_port}/start", 1.0)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
        self.assertIn("error", result)
        self.assertEqual(requests, ["/start"])


if __name__ == "__main__":
    unittest.main()
