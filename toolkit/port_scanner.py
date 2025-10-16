#!/usr/bin/env python3
"""
Simple, safe TCP connect port scanner.
Usage examples:
  python port_scanner.py --host 127.0.0.1
  python port_scanner.py --host example.com --ports 22,80,443,8000-8010 --threads 50 --timeout 0.5
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import argparse
import time
import json
from datetime import datetime
from typing import List, Tuple, Dict, Optional, Set

# --- Helper: parse ports string like "22,80,1000-1010"
def parse_ports(ports_str: str) -> List[int]:
    if not ports_str:
        return list(range(1, 1025))
    result: Set[int] = set()
    tokens = ports_str.split(",")
    for t in tokens:
        t = t.strip()
        if not t:
            continue
        if "-" in t:
            a, b = t.split("-", 1)
            start, end = int(a), int(b)
            if start > end:
                start, end = end, start
            result.update(range(max(1, start), min(65535, end) + 1))
        else:
            result.add(int(t))
    return sorted(result)

# --- Try to guess a service name for an open port
def guess_service(port: int) -> str:
    try:
        return socket.getservbyport(port)
    except OSError:
        common = {
            22: "ssh", 80: "http", 443: "https", 21: "ftp",
            25: "smtp", 53: "dns", 3306: "mysql", 3389: "rdp",
            5900: "vnc", 8080: "http-proxy"
        }
        return common.get(port, "unknown")

# --- Scan a single port (returns tuple (port, is_open))
def scan_port(target_ip: str, port: int, timeout: float = 0.5) -> Tuple[int, bool, Optional[str]]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((target_ip, port))
        if code == 0:
            service = guess_service(port)
            return (port, True, service)
        else:
            return (port, False, None)
    except socket.error:
        return (port, False, None)
    finally:
        s.close()

# --- Concurrent scanning wrapper
def scan_ports_concurrent(host: str, ports: List[int], timeout: float = 0.5, workers: int = 100) -> Dict[str, object]:
    start_time = time.time()
    try:
        target_ip = socket.gethostbyname(host)
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {host}")

    open_ports = []
    total = len(ports)
    if workers < 1:
        workers = 1
    if workers > 1000:
        workers = 1000  # pragmatic cap

    with ThreadPoolExecutor(max_workers=workers) as exe:
        futures = {exe.submit(scan_port, target_ip, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            port, is_open, service = fut.result()
            if is_open:
                open_ports.append({"port": port, "service": service})

    duration = time.time() - start_time
    return {
        "host": host,
        "ip": target_ip,
        "scanned_ports": total,
        "open_ports": sorted(open_ports, key=lambda x: x["port"]),
        "duration_seconds": round(duration, 3),
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }

# --- CLI
def main():
    parser = argparse.ArgumentParser(description="Simple TCP connect port scanner (ethical/testing use only).")
    parser.add_argument("--host", required=True, help="Host or IP to scan (example: 127.0.0.1 or example.com)")
    parser.add_argument("--ports", default="1-1024", help="Ports list, e.g. '22,80,443,8000-8010' (default 1-1024)")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket timeout in seconds (default 0.5)")
    parser.add_argument("--threads", type=int, default=100, help="Number of concurrent threads (default 100)")
    parser.add_argument("--out", default=None, help="Optional output JSON filename")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    # safety guard: if user asks to scan many ports, warn (but still continue)
    if len(ports) > 20000:
        print(f"[!] You requested {len(ports)} ports — that's a lot. Consider scanning fewer ports or raising timeout/threads cautiously.")

    print(f"Scanning {args.host} ({len(ports)} ports) with timeout={args.timeout}s and threads={args.threads} ...")
    try:
        result = scan_ports_concurrent(args.host, ports, timeout=args.timeout, workers=args.threads)
    except ValueError as e:
        print("Error:", e)
        return

    print(f"Scan complete in {result['duration_seconds']}s — open ports: {len(result['open_ports'])}")
    for p in result["open_ports"]:
        print(f"  - {p['port']}\t{p['service']}")

    if args.out:
        with open(args.out, "w") as f:
            json.dump(result, f, indent=2)
        print(f"Results written to {args.out}")

if __name__ == "__main__":
    main()