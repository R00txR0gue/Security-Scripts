#!/usr/bin/env python3
"""TCP connect scanner. Use only on systems you are authorised to test."""
import argparse
import json
import socket
from concurrent.futures import ThreadPoolExecutor


def service_name(port):
    """Usual service for a port number. This is a lookup, not proof."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(sock):
    """Return what the service sends first, if anything."""
    try:
        return sock.recv(1024).decode(errors="replace").strip()
    except OSError:
        return ""


def scan_port(host, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((host, port)) != 0:
                return None
        except OSError:
            return None
        return {"port": port, "service": service_name(port), "banner": grab_banner(sock)}


def parse_ports(text):
    start, _, end = text.partition("-")
    start = int(start)
    end = int(end) if end else start
    if not 1 <= start <= end <= 65535:
        raise argparse.ArgumentTypeError("use a port or range within 1-65535")
    return range(start, end + 1)


def main():
    parser = argparse.ArgumentParser(description="Simple TCP connect scanner")
    parser.add_argument("target", help="IPv4 address or hostname")
    parser.add_argument("-p", "--ports", type=parse_ports, default=range(1, 1025))
    parser.add_argument("-t", "--threads", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("-o", "--output", help="save results as JSON")
    args = parser.parse_args()

    try:
        host = socket.gethostbyname(args.target)
    except socket.gaierror:
        parser.error(f"cannot resolve {args.target}")

    print(f"Scanning {host} ...")
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        results = pool.map(lambda p: scan_port(host, p, args.timeout), args.ports)
        open_ports = [r for r in results if r]

    for r in open_ports:
        print(f"{r['port']:>5}/tcp  {r['service']:<12} {r['banner'][:60]!r}")
    print(f"Scan complete. {len(open_ports)} open port(s).")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"target": host, "open_ports": open_ports}, f, indent=2)


if __name__ == "__main__":
    main()
