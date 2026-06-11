# homelab-tools

Lightweight network security tools for home lab use.

## Tools

### network_scanner.py
Simple Python network scanner for host discovery and port scanning.

**Features:**
- Single host or full CIDR range scanning
- Multi-threaded
- Common ports built-in
- Hostname resolution
- No external dependencies

**Usage:**
```bash
python3 network_scanner.py --host 192.168.1.1
python3 network_scanner.py --host 192.168.1.1 --ports 22 80 443
python3 network_scanner.py --network 192.168.1.0/24
```

## Requirements
- Python 3.7+

## Disclaimer
For use on networks you own or have explicit permission to test.

## Author
KEEMZ | Cairo, EG — Security Researcher

## License
MIT
