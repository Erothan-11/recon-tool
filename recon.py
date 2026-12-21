#!/usr/bin/env python3
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Recon Tool - Automated Reconnaissance & Enumeration
Author: Fran Rudes (@Erothan-11)
Description: Multi-module recon tool for authorized pentesting engagements.
             Port scanning, service detection, DNS enum, web discovery.
Usage: python3 recon.py <target> [options]
"""

import argparse
import socket
import sys
import os
import json
import concurrent.futures
import subprocess
import re
import shutil
import secrets
import ipaddress
from datetime import datetime
from pathlib import Path

# --- Colors ---
class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[0;36m"
    MAGENTA = "\033[0;35m"
    BOLD = "\033[1m"
    NC = "\033[0m"

    @staticmethod
    def disable():
        C.RED = C.GREEN = C.YELLOW = C.CYAN = C.MAGENTA = C.BOLD = C.NC = ""


# --- Console setup ---
def setup_console():
    """Avoid UnicodeEncodeError on consoles/pipes that cannot encode the
    banner (e.g. cp1252 on Windows when output is redirected) and enable
    ANSI colors on Windows 10+."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass
    if os.name == "nt":
        os.system("")  # turns on VT100 processing in the Windows console


def can_print_unicode():
    enc = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        "\u2588\u2554".encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


# --- Output ---
def banner():
    if not can_print_unicode():
        print(f"\n{C.CYAN}{C.BOLD}  RECON{C.NC}\n  {C.BOLD}Recon Tool v1.1 - @Erothan-11{C.NC}\n")
        return
    print(f"""{C.CYAN}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
  {C.NC}{C.BOLD}Recon Tool v1.1 - @Erothan-11{C.NC}
""")


def header(title):
    print(f"\n{C.CYAN}{'='*60}{C.NC}")
    print(f"{C.CYAN} {C.BOLD}{title}{C.NC}")
    print(f"{C.CYAN}{'='*60}{C.NC}")


def found(msg):
    print(f"  {C.GREEN}[+]{C.NC} {msg}")


def info(msg):
    print(f"  {C.CYAN}[*]{C.NC} {msg}")


def warn(msg):
    print(f"  {C.YELLOW}[!]{C.NC} {msg}")


def error(msg):
    print(f"  {C.RED}[-]{C.NC} {msg}")


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def url_host(host):
    """Wrap IPv6 literals in brackets for use in URLs."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


# ===================================================================
# MODULE 1: TARGET RESOLUTION
# ===================================================================
def resolve_target(target):
    """Resolve target to IP and get basic info."""
    header("TARGET RESOLUTION")
    results = {"target": target, "ips": [], "hostname": None}

    if is_ip(target):
        results["ips"].append(target)
        found(f"Target is an IP: {target}")
    else:
        try:
            ip = socket.gethostbyname(target)
            results["ips"].append(ip)
            found(f"Resolved: {target} -> {ip}")
        except socket.gaierror:
            error(f"Cannot resolve target: {target}")
            return results

    # Reverse DNS
    for ip in results["ips"]:
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            results["hostname"] = hostname
            found(f"Reverse DNS: {ip} -> {hostname}")
        except (socket.herror, socket.gaierror, OSError):
            info(f"No reverse DNS for {ip}")

    # Additional IPs (if domain)
    try:
        addr_info = socket.getaddrinfo(target, None)
        all_ips = sorted(set(entry[4][0] for entry in addr_info))
        for ip in all_ips:
            if ip not in results["ips"]:
                results["ips"].append(ip)
                found(f"Additional IP: {ip}")
    except socket.gaierror:
        pass

    return results


# ===================================================================
# MODULE 2: PORT SCANNING
# ===================================================================
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9090: "Web-Console", 27017: "MongoDB"
}

# Port lists taken from nmap's nmap-services frequency data
# (`nmap --top-ports 100` / `--top-ports 1000`, TCP).
_NMAP_TOP_100 = (
    "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,"
    "179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,"
    "990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,2049,"
    "2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,"
    "5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,"
    "8080-8081,8443,8888,9100,9999-10000,32768,49152-49157"
)

_NMAP_TOP_1000 = (
    "1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,"
    "106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,"
    "222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,"
    "427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,"
    "554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,"
    "700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,"
    "880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,"
    "1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,"
    "1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,"
    "1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,"
    "1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,"
    "1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,"
    "1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,"
    "1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,"
    "1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,"
    "2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,"
    "2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,"
    "2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,"
    "2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,"
    "2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,"
    "2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,"
    "3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,"
    "3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,"
    "3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,"
    "3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,"
    "3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,"
    "4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,"
    "5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,"
    "5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,"
    "5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,"
    "5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,"
    "5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,"
    "5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,"
    "6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,"
    "6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,"
    "7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,"
    "7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,"
    "8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,"
    "8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,"
    "8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,"
    "9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,"
    "9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,"
    "9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,"
    "10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,"
    "10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,"
    "13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,"
    "16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,"
    "18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,"
    "20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,"
    "25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,"
    "30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,"
    "38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,"
    "49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,"
    "50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,"
    "54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,"
    "60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389"
)


def parse_port_spec(spec):
    """Parse '22,80,8000-8100' into a sorted list of ints (1-65535)."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            ports.update(range(a, b + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"port out of range: {bad[0]}")
    return sorted(ports)


TOP_100 = parse_port_spec(_NMAP_TOP_100)
TOP_1000 = parse_port_spec(_NMAP_TOP_1000)
WELL_KNOWN = list(range(1, 1025))


def scan_port(ip, port, timeout):
    """Scan a single port. Returns (port, banner) or None."""
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        if result == 0:
            # Try banner grab
            banner = ""
            try:
                sock.settimeout(2)
                # Send probe for HTTP
                if port in (80, 8080, 8000, 8888, 8081, 443, 8443):
                    sock.send(b"HEAD / HTTP/1.0\r\nHost: " + url_host(ip).encode() + b"\r\n\r\n")
                else:
                    sock.send(b"\r\n")
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                # Clean up banner - first line only
                banner = banner.split("\n")[0][:100]
            except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
                pass
            sock.close()
            return (port, banner)
        sock.close()
        return None
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def port_scan(ip, port_range="top1000", timeout=1.0, threads=100):
    """Scan ports on target IP."""
    header("PORT SCAN")
    info(f"Target: {ip}")
    info(f"Range: {port_range}")
    info(f"Threads: {threads} | Timeout: {timeout}s")

    # Determine ports to scan
    presets = {
        "top100": TOP_100,
        "top1000": TOP_1000,
        "wellknown": WELL_KNOWN,
        "common": sorted(COMMON_PORTS.keys()),
        "full": range(1, 65536),
    }
    if port_range in presets:
        ports = presets[port_range]
    else:
        try:
            ports = parse_port_spec(port_range)
        except ValueError as e:
            error(f"Invalid port specification '{port_range}': {e}")
            return []

    info(f"Scanning {len(ports)} ports...")
    print()

    open_ports = []
    start_time = datetime.now()

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, ip, port, timeout): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                port, banner = result
                service = COMMON_PORTS.get(port, "unknown")
                open_ports.append({"port": port, "service": service, "banner": banner})
                banner_str = f" | {banner}" if banner else ""
                found(f"{port}/tcp  {C.BOLD}{service:<15}{C.NC}{banner_str}")

    elapsed = (datetime.now() - start_time).total_seconds()
    print()
    info(f"Scan completed in {elapsed:.1f}s")
    info(f"Open ports: {len(open_ports)}/{len(ports)}")

    return sorted(open_ports, key=lambda x: x["port"])


# ===================================================================
# MODULE 3: DNS ENUMERATION
# ===================================================================
def dns_enum(target):
    """DNS enumeration using system dig/nslookup."""
    header("DNS ENUMERATION")

    results = {"records": {}}

    # Check if dig is available
    if is_ip(target):
        info("Target is an IP, skipping DNS record enumeration")
        return results

    dig_available = shutil.which("dig") is not None

    if not dig_available:
        # Fallback to nslookup
        info("dig not found, using nslookup")
        try:
            output = subprocess.run(
                ["nslookup", "-type=any", target],
                capture_output=True, text=True, timeout=10
            ).stdout
            info(f"nslookup output:")
            for line in output.strip().split("\n"):
                info(f"  {line}")
        except (subprocess.TimeoutExpired, FileNotFoundError):
            error("nslookup not available")
        return results

    # Query common record types
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

    for rtype in record_types:
        try:
            output = subprocess.run(
                ["dig", "+short", rtype, target],
                capture_output=True, text=True, timeout=10
            ).stdout.strip()

            if output:
                records = [r for r in output.split("\n") if r]
                results["records"][rtype] = records
                for record in records:
                    found(f"{rtype:6s} {record}")
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

    if not results["records"]:
        info("No DNS records found (target might be an IP)")

    # Zone transfer attempt
    info("Attempting zone transfer...")
    ns_records = results["records"].get("NS", [])
    for ns in ns_records:
        ns = ns.rstrip(".")
        try:
            output = subprocess.run(
                ["dig", "axfr", target, f"@{ns}"],
                capture_output=True, text=True, timeout=15
            ).stdout
            if "XFR size" in output and "0 records" not in output:
                warn(f"Zone transfer successful on {ns}!")
                for line in output.strip().split("\n")[:20]:
                    if line and not line.startswith(";"):
                        found(f"  {line}")
            else:
                info(f"Zone transfer denied on {ns}")
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

    return results


# ===================================================================
# MODULE 4: SUBDOMAIN ENUMERATION
# ===================================================================
DEFAULT_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
    "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
    "vpn", "remote", "gateway", "proxy",
    "admin", "administrator", "panel", "cpanel", "whm",
    "dev", "develop", "development", "staging", "stage", "test",
    "api", "app", "apps", "mobile",
    "blog", "shop", "store", "portal", "wiki", "docs",
    "db", "database", "mysql", "postgres", "mongo", "redis",
    "git", "gitlab", "github", "svn", "repo",
    "ci", "cd", "jenkins", "build", "deploy",
    "monitor", "monitoring", "grafana", "kibana", "prometheus",
    "elastic", "elk", "log", "logs", "syslog",
    "backup", "bak", "old", "new", "legacy",
    "cdn", "static", "assets", "media", "img", "images",
    "auth", "sso", "login", "oauth", "id", "identity",
    "intranet", "internal", "corp", "office",
    "mx", "mx1", "mx2", "smtp1", "smtp2",
    "cloud", "aws", "azure", "gcp",
    "status", "health", "ping",
    "jira", "confluence", "slack", "teams",
    "exchange", "owa", "autodiscover",
    "www2", "www3", "web", "web1", "web2",
    "node1", "node2", "server", "server1", "server2",
    "firewall", "fw", "waf",
    "cache", "varnish", "nginx", "apache",
    "k8s", "kubernetes", "docker", "container",
    "sandbox", "demo", "beta", "alpha", "pre", "prod",
]


def subdomain_enum(target, wordlist=None, threads=50):
    """Enumerate subdomains via DNS resolution."""
    header("SUBDOMAIN ENUMERATION")

    # Skip if target is an IP
    if is_ip(target):
        info("Target is an IP, skipping subdomain enumeration")
        return []

    # Load wordlist
    if wordlist and Path(wordlist).exists():
        with open(wordlist, encoding="utf-8", errors="ignore") as f:
            subdomains = [line.strip() for line in f if line.strip()]
        info(f"Loaded {len(subdomains)} subdomains from {wordlist}")
    else:
        subdomains = DEFAULT_SUBDOMAINS
        info(f"Using built-in wordlist ({len(subdomains)} entries)")

    found_subs = []

    def resolve_all(fqdn):
        try:
            return set(socket.gethostbyname_ex(fqdn)[2])
        except (socket.gaierror, socket.herror, UnicodeError, OSError):
            return set()

    # Wildcard DNS detection: random labels that should not exist
    wildcard_ips = set()
    for _ in range(3):
        wildcard_ips |= resolve_all(f"{secrets.token_hex(8)}.{target}")
    if wildcard_ips:
        warn(f"Wildcard DNS detected (*.{target} -> {', '.join(sorted(wildcard_ips))})")
        info("Results that only resolve to those IPs will be ignored")

    def check_subdomain(sub):
        fqdn = f"{sub}.{target}"
        ips = resolve_all(fqdn)
        if not ips:
            return None
        if wildcard_ips and ips <= wildcard_ips:
            return None
        return (fqdn, ", ".join(sorted(ips)))

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(check_subdomain, sub): sub for sub in subdomains}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                fqdn, ip = result
                found_subs.append({"subdomain": fqdn, "ip": ip})
                found(f"{fqdn:<40s} -> {ip}")

    print()
    info(f"Found {len(found_subs)} subdomains")
    return sorted(found_subs, key=lambda x: x["subdomain"])


# ===================================================================
# MODULE 5: WEB DISCOVERY
# ===================================================================
USER_AGENT = "Mozilla/5.0 (compatible; ReconTool/1.1)"

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.env",
    "/wp-login.php", "/admin", "/login", "/.well-known/security.txt",
    "/server-status", "/server-info", "/phpinfo.php",
    "/api", "/api/v1", "/swagger", "/graphql",
]

# Status codes worth reporting for a path probe
INTERESTING_STATUS = {200, 204, 301, 302, 307, 308, 401, 403}


def web_discovery(target, ports=None):
    """Basic web discovery: headers, technologies, common paths."""
    header("WEB DISCOVERY")

    import urllib.request
    import urllib.error
    import ssl

    if ports is None:
        ports = [80, 443, 8080, 8443]

    results = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx), NoRedirect()
    )

    def fetch(url, method="GET", timeout=5, max_body=1024 * 1024):
        """Return (status, headers, body_len) without following redirects,
        or None if the host is unreachable."""
        req = urllib.request.Request(url, method=method)
        req.add_header("User-Agent", USER_AGENT)
        try:
            resp = opener.open(req, timeout=timeout)
            body = resp.read(max_body) if method != "HEAD" else b""
            return resp.status, resp.headers, len(body)
        except urllib.error.HTTPError as e:
            try:
                body = e.read(max_body) if method != "HEAD" else b""
            except Exception:
                body = b""
            return e.code, e.headers, len(body)
        except (urllib.error.URLError, ConnectionError, OSError, socket.timeout, ValueError):
            return None

    live_bases = []
    host = url_host(target)

    for port in ports:
        scheme = "https" if port in (443, 8443) else "http"
        default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        base = f"{scheme}://{host}" if default else f"{scheme}://{host}:{port}"

        res = fetch(base + "/", method="HEAD")
        if res is None or res[0] == 405:
            # some servers reject HEAD; retry with GET
            res = fetch(base + "/") or res
        if res is None:
            continue
        status, headers, _ = res
        live_bases.append(base)

        info(f"{C.BOLD}{base}{C.NC} [{status}]")
        # HTTPMessage.get() is case-insensitive
        results[base] = {"status": status, "headers": dict(headers.items())}

        interesting = ["Server", "X-Powered-By", "X-Generator",
                       "X-AspNet-Version", "X-Runtime", "Via"]
        for h in interesting:
            val = headers.get(h)
            if val:
                found(f"  {h}: {val}")
        location = headers.get("Location")
        if location:
            info(f"  Location: {location}")

        security_headers = {
            "Content-Security-Policy": "CSP",
            "X-Frame-Options": "Clickjacking protection (or CSP frame-ancestors)",
            "X-Content-Type-Options": "MIME sniffing protection",
            "Referrer-Policy": "Referrer leakage control",
        }
        if scheme == "https":
            security_headers["Strict-Transport-Security"] = "HSTS"
        for sh, desc in security_headers.items():
            val = headers.get(sh)
            if val is None:
                warn(f"  Missing: {sh} ({desc})")
            else:
                found(f"  {sh}: {val}")

    # Common paths, compared against a baseline for a path that cannot exist
    for base in live_bases:
        rand_path = "/" + secrets.token_hex(10)
        baseline = fetch(base + rand_path)
        if baseline is None:
            continue
        b_status, b_headers, b_len = baseline
        b_loc = (b_headers.get("Location") or "").replace(rand_path, "{P}")
        if b_status in INTERESTING_STATUS:
            info(f"{base}: unknown paths return {b_status} "
                 f"({b_len} bytes) - filtering matches like it")

        any_found = False
        for path in COMMON_PATHS:
            res = fetch(base + path, timeout=4)
            if res is None:
                continue
            status, headers, size = res
            if status not in INTERESTING_STATUS:
                continue
            loc = headers.get("Location") or ""
            if status == b_status:
                if status in (301, 302, 307, 308):
                    if loc.replace(path, "{P}") == b_loc:
                        continue
                else:
                    tolerance = max(len(path), len(rand_path)) * 2 + b_len * 0.02
                    if abs(size - b_len) <= tolerance:
                        continue
            if not any_found:
                info(f"Interesting paths on {base}:")
                any_found = True
            extra = f" -> {loc}" if loc else f" ({size} bytes)"
            found(f"  {path} [{status}]{extra}")
            results.setdefault(base, {}).setdefault("paths", []).append(
                {"path": path, "status": status, "length": size, "location": loc}
            )

    return results


# ===================================================================
# MODULE 6: WHOIS (if available)
# ===================================================================
def whois_lookup(target):
    """WHOIS lookup using system whois command."""
    header("WHOIS LOOKUP")

    try:
        output = subprocess.run(
            ["whois", target],
            capture_output=True, text=True, timeout=15
        ).stdout

        if not output.strip():
            info("No WHOIS data returned")
            return {}

        results = {}
        interesting_fields = [
            "Registrant", "Admin", "Tech", "Name Server",
            "Creation Date", "Registry Expiry", "Updated Date",
            "Registrar", "DNSSEC", "Organization", "Country",
            "descr", "netname", "origin", "country"
        ]

        for line in output.split("\n"):
            line = line.strip()
            for field in interesting_fields:
                if line.lower().startswith(field.lower()):
                    info(f"  {line}")
                    key = line.split(":")[0].strip()
                    val = ":".join(line.split(":")[1:]).strip()
                    results[key] = val
                    break

        return results

    except FileNotFoundError:
        info("whois command not available")
        return {}
    except subprocess.TimeoutExpired:
        error("WHOIS lookup timed out")
        return {}


# ===================================================================
# REPORT GENERATION
# ===================================================================
def save_report(target, all_results, output_dir):
    """Save scan results to JSON and TXT."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # IPv6 ':' and other characters are not valid in Windows file names
    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", target).strip(".") or "target"

    # JSON report
    json_file = os.path.join(output_dir, f"recon_{safe_target}_{timestamp}.json")
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2, default=str)
    info(f"JSON report: {json_file}")

    # TXT summary
    txt_file = os.path.join(output_dir, f"recon_{safe_target}_{timestamp}.txt")
    with open(txt_file, "w", encoding="utf-8") as f:
        f.write(f"Recon Report - {target}\n")
        f.write(f"Date: {datetime.now().isoformat()}\n")
        f.write(f"{'='*60}\n\n")

        if "ports" in all_results:
            f.write("OPEN PORTS\n")
            f.write("-" * 40 + "\n")
            for p in all_results["ports"]:
                f.write(f"  {p['port']}/tcp  {p['service']:<15s}  {p.get('banner', '')}\n")
            f.write("\n")

        if "subdomains" in all_results:
            f.write("SUBDOMAINS\n")
            f.write("-" * 40 + "\n")
            for s in all_results["subdomains"]:
                f.write(f"  {s['subdomain']:<40s} -> {s['ip']}\n")
            f.write("\n")

        if "dns" in all_results and all_results["dns"].get("records"):
            f.write("DNS RECORDS\n")
            f.write("-" * 40 + "\n")
            for rtype, records in all_results["dns"]["records"].items():
                for r in records:
                    f.write(f"  {rtype:6s} {r}\n")
            f.write("\n")

    info(f"TXT report: {txt_file}")


# ===================================================================
# MAIN
# ===================================================================
def main():
    parser = argparse.ArgumentParser(
        description="Recon Tool - Automated Reconnaissance & Enumeration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 recon.py example.com
  python3 recon.py example.com --ports top100
  python3 recon.py example.com --ports full --threads 200
  python3 recon.py 10.10.10.1 --ports 1-1000 --skip-web
  python3 recon.py example.com --modules ports,dns,subs --output ./results
        """
    )
    parser.add_argument("target", help="Target IP or domain")
    parser.add_argument("--ports", default="top1000",
                       help="Ports: top100, top1000 (nmap frequency lists), wellknown (1-1024), "
                            "common (27 named services), full (1-65535), or a list/range "
                            "like 1-1000 or 22,80,8000-8100 (default: top1000)")
    parser.add_argument("--threads", type=int, default=100,
                       help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                       help="Port scan timeout in seconds (default: 1.0)")
    parser.add_argument("--modules", default="all",
                       help="Modules to run: all, or comma-separated: ports,dns,subs,web,whois")
    parser.add_argument("--wordlist", help="Custom subdomain wordlist file")
    parser.add_argument("--output", default="./reports",
                       help="Output directory for reports (default: ./reports)")
    parser.add_argument("--no-color", action="store_true",
                       help="Disable colored output")
    parser.add_argument("--skip-web", action="store_true",
                       help="Skip web discovery module")

    args = parser.parse_args()

    setup_console()
    if args.no_color or not sys.stdout.isatty():
        C.disable()

    banner()
    info(f"Target: {C.BOLD}{args.target}{C.NC}")
    info(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # Determine modules
    if args.modules == "all":
        modules = ["resolve", "ports", "dns", "subs", "web", "whois"]
    else:
        modules = ["resolve"] + [m.strip() for m in args.modules.split(",") if m.strip()]

    if args.skip_web and "web" in modules:
        modules.remove("web")

    all_results = {
        "target": args.target,
        "scan_date": datetime.now().isoformat(),
    }

    # Run modules
    if "resolve" in modules:
        resolve_results = resolve_target(args.target)
        all_results["resolve"] = resolve_results
        target_ip = resolve_results["ips"][0] if resolve_results["ips"] else args.target
    else:
        target_ip = args.target

    if "ports" in modules:
        open_ports = port_scan(target_ip, args.ports, args.timeout, args.threads)
        all_results["ports"] = open_ports

    if "dns" in modules:
        dns_results = dns_enum(args.target)
        all_results["dns"] = dns_results

    if "subs" in modules:
        subs = subdomain_enum(args.target, args.wordlist, args.threads)
        all_results["subdomains"] = subs

    if "web" in modules:
        # Use open ports if available, otherwise defaults
        web_ports = None
        if "ports" in all_results:
            web_ports = [p["port"] for p in all_results["ports"]
                        if p["port"] in (80, 443, 8080, 8443, 8000, 8888, 3000, 9090)]
        if not web_ports:
            web_ports = [80, 443]
        web_results = web_discovery(args.target, web_ports)
        all_results["web"] = web_results

    if "whois" in modules:
        whois_results = whois_lookup(args.target)
        all_results["whois"] = whois_results

    # Save report
    header("REPORT")
    save_report(args.target, all_results, args.output)

    # Summary
    header("SUMMARY")
    info(f"Target: {args.target}")
    if "ports" in all_results:
        info(f"Open ports: {len(all_results['ports'])}")
    if "subdomains" in all_results:
        info(f"Subdomains found: {len(all_results['subdomains'])}")
    if "dns" in all_results:
        total_records = sum(len(v) for v in all_results["dns"].get("records", {}).values())
        info(f"DNS records: {total_records}")
    info(f"Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()


if __name__ == "__main__":
    main()
