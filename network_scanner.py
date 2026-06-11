#!/usr/bin/env python3
"""
network_scanner.py - Simple Home Lab Network Scanner
Author: KEEMZ | Cairo
License: MIT
"""

import socket
import ipaddress
import argparse
import concurrent.futures
from datetime import datetime

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5900, 8080, 8443]

def scan_port(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            try:
                service = socket.getservbyport(port)
            except OSError:
                service = "unknown"
            return {"port": port, "state": "open", "service": service}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return {"port": port, "state": "closed", "service": None}

def scan_host(host, ports, timeout=1.0):
    results = {"host": host, "timestamp": datetime.now().isoformat(), "open_ports": []}
    try:
        results["hostname"] = socket.gethostbyaddr(host)[0]
    except socket.herror:
        results["hostname"] = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(scan_port, host, port, timeout): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result["state"] == "open":
                results["open_ports"].append(result)
    results["open_ports"].sort(key=lambda x: x["port"])
    return results

def scan_network(cidr, ports, timeout=1.0):
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError as e:
        print(f"[!] Invalid CIDR: {e}")
        return []
    hosts = [str(ip) for ip in network.hosts()]
    print(f"[*] Scanning {len(hosts)} hosts in {cidr}")
    results = []
    for host in hosts:
        result = scan_host(host, ports, timeout)
        if result["open_ports"]:
            print(f"[+] {host} ({result.get('hostname', 'N/A')})")
            for p in result["open_ports"]:
                print(f"    {p['port']}/tcp  open  {p['service']}")
            results.append(result)
    return results

def main():
    parser = argparse.ArgumentParser(description="Home Lab Network Scanner")
    parser.add_argument("--host", help="Single host to scan")
    parser.add_argument("--network", help="Network CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("--ports", nargs="+", type=int, default=COMMON_PORTS)
    parser.add_argument("--timeout", type=float, default=1.0)
    args = parser.parse_args()
    print(f"\n{'='*50}\n  Network Scanner | KEEMZ | Cairo\n  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n{'='*50}\n")
    if args.host:
        result = scan_host(args.host, args.ports, args.timeout)
        print(f"[+] {args.host} ({result.get('hostname', 'N/A')})")
        for p in result["open_ports"]:
            print(f"    {p['port']}/tcp  open  {p['service']}")
        if not result["open_ports"]:
            print("    No open ports found.")
    elif args.network:
        scan_network(args.network, args.ports, args.timeout)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
