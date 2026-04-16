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


# --- Output ---
def banner():
    print(f"""{C.CYAN}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
  {C.NC}{C.BOLD}Recon Tool v1.0 - @Erothan-11{C.NC}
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


# ===================================================================
# MODULE 1: TARGET RESOLUTION
# ===================================================================
def resolve_target(target):
    """Resolve target to IP and get basic info."""
    header("TARGET RESOLUTION")
    results = {"target": target, "ips": [], "hostname": None}

    try:
        ip = socket.gethostbyname(target)
        results["ips"].append(ip)
        found(f"Resolved: {target} -> {ip}")
    except socket.gaierror:
        # Maybe it's already an IP
        try:
            socket.inet_aton(target)
            results["ips"].append(target)
            found(f"Target is an IP: {target}")
        except socket.error:
            error(f"Cannot resolve target: {target}")
            return results

    # Reverse DNS
    for ip in results["ips"]:
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            results["hostname"] = hostname
            found(f"Reverse DNS: {ip} -> {hostname}")
        except socket.herror:
            info(f"No reverse DNS for {ip}")

    # Additional IPs (if domain)
    try:
        addr_info = socket.getaddrinfo(target, None)
        all_ips = list(set(info[4][0] for info in addr_info))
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

TOP_1000 = sorted(set(
    list(COMMON_PORTS.keys()) +
    list(range(1, 1024)) +
    [1080, 1099, 1194, 1723, 2049, 2082, 2083, 2086, 2087,
     2181, 2222, 3000, 3128, 3268, 3269, 4443, 4444, 4567,
     5000, 5001, 5060, 5222, 5601, 5672, 5984, 6000, 6443,
     6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669,
     7001, 7002, 7443, 8000, 8001, 8008, 8081, 8082, 8180,
     8443, 8500, 8834, 8888, 8983, 9000, 9001, 9042, 9090,
     9091, 9200, 9300, 9418, 9999, 10000, 10250, 10443,
     11211, 27017, 27018, 50000, 50070]
))


def scan_port(ip, port, timeout):
    """Scan a single port. Returns (port, banner) or None."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        if result == 0:
            # Try banner grab
            banner = ""
            try:
                sock.settimeout(2)
                # Send probe for HTTP
                if port in (80, 8080, 8000, 8888, 8081, 443, 8443):
                    sock.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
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
    if port_range == "top1000":
        ports = TOP_1000
    elif port_range == "common":
        ports = sorted(COMMON_PORTS.keys())
    elif port_range == "full":
        ports = range(1, 65536)
    elif "-" in port_range:
        start, end = port_range.split("-")
        ports = range(int(start), int(end) + 1)
    else:
        ports = [int(p) for p in port_range.split(",")]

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
    dig_available = subprocess.run(
        ["which", "dig"], capture_output=True, text=True
    ).returncode == 0 if os.name != "nt" else subprocess.run(
        ["where", "dig"], capture_output=True, text=True
    ).returncode == 0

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
    try:
        socket.inet_aton(target)
        info("Target is an IP, skipping subdomain enumeration")
        return []
    except socket.error:
        pass

    # Load wordlist
    if wordlist and Path(wordlist).exists():
        with open(wordlist) as f:
            subdomains = [line.strip() for line in f if line.strip()]
        info(f"Loaded {len(subdomains)} subdomains from {wordlist}")
    else:
        subdomains = DEFAULT_SUBDOMAINS
        info(f"Using built-in wordlist ({len(subdomains)} entries)")

    found_subs = []

    def check_subdomain(sub):
        fqdn = f"{sub}.{target}"
        try:
            ip = socket.gethostbyname(fqdn)
            return (fqdn, ip)
        except socket.gaierror:
            return None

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
def web_discovery(target, ports=None):
    """Basic web discovery: headers, technologies, common paths."""
    header("WEB DISCOVERY")

    try:
        import urllib.request
        import urllib.error
        import ssl
    except ImportError:
        error("urllib not available")
        return {}

    if ports is None:
        ports = [80, 443, 8080, 8443]

    results = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    for port in ports:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{target}:{port}"

        try:
            req = urllib.request.Request(url, method="HEAD")
            req.add_header("User-Agent", "Mozilla/5.0 (compatible; ReconTool/1.0)")
            response = urllib.request.urlopen(req, timeout=5, context=ctx)

            info(f"{C.BOLD}{url}{C.NC} [{response.status}]")

            headers = dict(response.headers)
            results[url] = {"status": response.status, "headers": headers}

            # Interesting headers
            interesting = ["Server", "X-Powered-By", "X-Generator",
                          "X-AspNet-Version", "X-Runtime", "Via"]
            for h in interesting:
                val = headers.get(h)
                if val:
                    found(f"  {h}: {val}")

            # Security headers check
            security_headers = {
                "X-Frame-Options": "Clickjacking protection",
                "X-Content-Type-Options": "MIME sniffing protection",
                "Strict-Transport-Security": "HSTS",
                "Content-Security-Policy": "CSP",
                "X-XSS-Protection": "XSS filter",
            }
            for sh, desc in security_headers.items():
                if sh not in headers:
                    warn(f"  Missing: {sh} ({desc})")
                else:
                    found(f"  {sh}: {headers[sh]}")

        except urllib.error.HTTPError as e:
            info(f"{url} [{e.code}]")
        except (urllib.error.URLError, ConnectionRefusedError, OSError, socket.timeout):
            pass

    # Common paths check
    common_paths = [
        "/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.env",
        "/wp-login.php", "/admin", "/login", "/.well-known/security.txt",
        "/server-status", "/server-info", "/phpinfo.php",
        "/api", "/api/v1", "/swagger", "/graphql",
    ]

    # Try on port 80/443
    for scheme, port in [("http", 80), ("https", 443)]:
        base = f"{scheme}://{target}"
        any_found = False

        for path in common_paths:
            url = f"{base}{path}"
            try:
                req = urllib.request.Request(url)
                req.add_header("User-Agent", "Mozilla/5.0 (compatible; ReconTool/1.0)")
                response = urllib.request.urlopen(req, timeout=3, context=ctx)
                if response.status == 200:
                    if not any_found:
                        info(f"Interesting paths on {base}:")
                        any_found = True
                    size = len(response.read())
                    found(f"  {path} [{response.status}] ({size} bytes)")
            except (urllib.error.HTTPError, urllib.error.URLError,
                    ConnectionRefusedError, OSError, socket.timeout):
                pass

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

    # JSON report
    json_file = os.path.join(output_dir, f"recon_{target}_{timestamp}.json")
    with open(json_file, "w") as f:
        json.dump(all_results, f, indent=2, default=str)
    info(f"JSON report: {json_file}")

    # TXT summary
    txt_file = os.path.join(output_dir, f"recon_{target}_{timestamp}.txt")
    with open(txt_file, "w") as f:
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
  python3 recon.py example.com --ports full --threads 200
  python3 recon.py 10.10.10.1 --ports 1-1000 --skip-web
  python3 recon.py example.com --modules ports,dns,subs --output ./results
        """
    )
    parser.add_argument("target", help="Target IP or domain")
    parser.add_argument("--ports", default="top1000",
                       help="Port range: top1000, common, full, 1-1000, 80,443 (default: top1000)")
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

    if args.no_color:
        C.disable()

    banner()
    info(f"Target: {C.BOLD}{args.target}{C.NC}")
    info(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # Determine modules
    if args.modules == "all":
        modules = ["resolve", "ports", "dns", "subs", "web", "whois"]
    else:
        modules = ["resolve"] + args.modules.split(",")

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
