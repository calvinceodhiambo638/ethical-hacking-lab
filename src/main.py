import argparse
import ipaddress
import json
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


PRIVATE_RANGES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def resolve_authorized_host(host):
    if host.lower() in ("localhost", "127.0.0.1", "::1"):
        return ["127.0.0.1"]
    ip = ipaddress.ip_address(host)
    if ip.is_loopback or any(ip in network for network in PRIVATE_RANGES):
        return [str(ip)]
    raise ValueError("Target rejected: use localhost or an RFC1918 private address.")


def resolve_url_host(url):
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must use http:// or https://")
    return parsed, resolve_authorized_host(parsed.hostname)


def parse_ports(value):
    ports = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        port = int(item)
        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid port: {port}")
        ports.append(port)
    if not ports:
        raise ValueError("At least one port is required")
    return sorted(set(ports))


def port_scan(host, ports, timeout):
    addresses = resolve_authorized_host(host)
    results = []
    for port in ports:
        status = "closed"
        service = ""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            try:
                sock.connect((addresses[0], port))
                status = "open"
                try:
                    service = socket.getservbyport(port)
                except OSError:
                    service = ""
            except (socket.timeout, ConnectionRefusedError, OSError):
                pass
        results.append({"port": port, "status": status, "service": service})
    return {"host": host, "resolved_address": addresses[0], "ports": results}


def audit_http(url, timeout):
    parsed, addresses = resolve_url_host(url)
    result = {"url": url, "resolved_address": addresses[0], "status": None, "headers": {}, "findings": []}

    ssl_context = ssl.create_default_context()
    if parsed.scheme == "https":
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE

    request = urllib.request.Request(url, headers={"User-Agent": "EthicalHackingLab/1.0"})
    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, message, headers, new_url):
            return None

    opener = urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_context),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            result["status"] = response.status
            result["headers"] = {key.lower(): value for key, value in response.headers.items()}
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        result["error"] = str(exc)
        return result

    required_headers = {
        "strict-transport-security": "HSTS header is missing",
        "content-security-policy": "Content-Security-Policy is missing",
        "x-content-type-options": "X-Content-Type-Options is missing",
        "x-frame-options": "X-Frame-Options is missing",
    }
    headers = result["headers"]
    for header, finding in required_headers.items():
        if header not in headers:
            result["findings"].append({"severity": "medium", "finding": finding, "recommendation": f"Add the {header} response header."})

    if parsed.scheme == "https":
        try:
            cert = ssl._create_unverified_context().wrap_socket(
                socket.socket(socket.AF_INET), server_hostname=parsed.hostname
            )
            cert.settimeout(timeout)
            cert.connect((addresses[0], parsed.port or 443))
            der = cert.getpeercert(binary_form=True)
            result["tls"] = {"certificate_present": bool(der), "protocol": cert.version()}
            cert.close()
        except OSError as exc:
            result["tls"] = {"error": str(exc)}
    return result


def build_report(host=None, url=None, ports=None, timeout=1.0):
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Authorized loopback/RFC1918 assessment only",
        "results": [],
    }
    if host:
        report["results"].append({"type": "tcp_scan", "data": port_scan(host, ports, timeout)})
    if url:
        report["results"].append({"type": "http_audit", "data": audit_http(url, timeout)})
    return report


def print_report(report):
    for result in report["results"]:
        print(f"\n[{result['type'].upper()}]")
        data = result["data"]
        if result["type"] == "tcp_scan":
            print(f"Host: {data['host']} ({data['resolved_address']})")
            for item in data["ports"]:
                if item["status"] == "open":
                    print(f"  OPEN  TCP/{item['port']} {item['service']}")
        else:
            print(f"URL: {data['url']} | Status: {data.get('status', 'unreachable')}")
            for finding in data["findings"]:
                print(f"  {finding['severity'].upper()}: {finding['finding']}")
    print()


def main():
    parser = argparse.ArgumentParser(description="Authorized ethical hacking lab reconnaissance")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan")
    scan.add_argument("host")
    scan.add_argument("--ports", default="22,80,443,8080")
    scan.add_argument("--timeout", type=float, default=1.0)

    audit = sub.add_parser("audit")
    audit.add_argument("url")
    audit.add_argument("--timeout", type=float, default=3.0)

    all_cmd = sub.add_parser("all")
    all_cmd.add_argument("host")
    all_cmd.add_argument("--ports", default="22,80,443,8080")
    all_cmd.add_argument("--timeout", type=float, default=1.0)

    for command in (scan, audit, all_cmd):
        command.add_argument("--json", metavar="PATH", help="Write the report to a JSON file")

    args = parser.parse_args()
    try:
        if args.command == "scan":
            report = build_report(host=args.host, ports=parse_ports(args.ports), timeout=args.timeout)
        elif args.command == "audit":
            report = build_report(url=args.url, timeout=args.timeout)
        else:
            report = build_report(
                host=args.host,
                url=f"http://{args.host}",
                ports=parse_ports(args.ports),
                timeout=args.timeout,
            )
        print_report(report)
        if args.json:
            Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"Report saved to {args.json}")
    except (ValueError, socket.gaierror) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
