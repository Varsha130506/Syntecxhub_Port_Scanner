#!/usr/bin/env python3
"""Multithreaded TCP port scanner. Scan only hosts you own or may test."""
import argparse
import errno
import logging
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


def parse_ports(text):
    """Turn '80', '20-25' or '22,80,8000-8010' into a sorted list of ports."""
    ports = set()
    for part in text.split(","):
        start, sep, end = part.strip().partition("-")
        try:
            first = int(start)
            last = int(end) if sep else first
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port: {part!r}")
        if not 1 <= first <= last <= 65535:
            raise argparse.ArgumentTypeError(f"invalid range: {part!r}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def positive(kind):
    def convert(text):
        value = kind(text)
        if value <= 0:
            raise argparse.ArgumentTypeError("must be greater than 0")
        return value
    return convert


def scan_port(ip, port, timeout):
    """Attempt a TCP connection and return (port, status)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
        return port, "open"
    except socket.timeout:
        return port, "timeout"
    except ConnectionRefusedError:
        return port, "closed"
    except OSError as exc:
        if exc.errno == errno.ETIMEDOUT:
            return port, "timeout"
        return port, f"error ({exc.strerror})"


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def main():
    parser = argparse.ArgumentParser(description="Multithreaded TCP port scanner")
    parser.add_argument("host", help="IPv4 address or hostname")
    parser.add_argument("-p", "--ports", type=parse_ports, default="1-1024",
                        help="e.g. 80 or 20-25 or 22,80,443 (default: 1-1024)")
    parser.add_argument("-t", "--timeout", type=positive(float), default=1.0,
                        help="seconds per port (default: 1.0)")
    parser.add_argument("-w", "--workers", type=positive(int), default=100,
                        help="number of threads (default: 100)")
    parser.add_argument("-o", "--output", default="scan_results.log",
                        help="log file (default: scan_results.log)")
    args = parser.parse_args()

    try:
        ip = socket.gethostbyname(args.host)
    except (socket.gaierror, UnicodeError):
        sys.exit(f"Error: could not resolve host '{args.host}'")

    try:
        handlers = [logging.StreamHandler(sys.stdout),
                    logging.FileHandler(args.output)]
    except OSError as exc:
        sys.exit(f"Error: cannot open log file: {exc}")
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s  %(message)s")

    logging.info("Scanning %s (%s), %d port(s)", args.host, ip, len(args.ports))
    counts = {"open": 0, "closed": 0, "timeout": 0, "error": 0}
    pool = ThreadPoolExecutor(max_workers=min(args.workers, 500))
    try:
        results = pool.map(lambda p: scan_port(ip, p, args.timeout), args.ports)
        for port, status in results:
            counts[status.split()[0]] += 1
            logging.info("Port %-5d %-8s %s", port, status, service_name(port))
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        logging.info("Scan cancelled by user")
        sys.exit(130)
    pool.shutdown()
    logging.info("Done: %(open)d open, %(closed)d closed, "
                 "%(timeout)d timed out, %(error)d errors", counts)


if __name__ == "__main__":
    main()
