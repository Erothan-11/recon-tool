# Recon Tool

![Python](https://img.shields.io/badge/Python_3-3776AB?style=flat-square&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Automated reconnaissance and enumeration tool for authorized pentesting engagements. Pure Python 3, no external dependencies.

## Modules

| Module | Description |
|---|---|
| **Target Resolution** | DNS resolution, reverse DNS, additional IPs |
| **Port Scan** | Multi-threaded TCP connect scan (IPv4 and IPv6) with banner grabbing |
| **DNS Enumeration** | A, AAAA, MX, NS, TXT, CNAME, SOA records + zone transfer attempt |
| **Subdomain Enum** | Dictionary-based subdomain discovery (130+ built-in entries) with wildcard DNS detection |
| **Web Discovery** | HTTP headers, security headers check (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, HSTS on HTTPS), common paths (robots.txt, .git, .env, admin...) with soft-404 filtering |
| **WHOIS** | Domain/IP registration data |

## Usage

```bash
# Full scan
python3 recon.py example.com

# Quick scan - nmap's 100 most frequent TCP ports
python3 recon.py example.com --ports top100

# Full 65k port scan with more threads
python3 recon.py example.com --ports full --threads 200

# Specific port range
python3 recon.py 10.10.10.1 --ports 1-1000

# Select modules
python3 recon.py example.com --modules ports,dns,subs

# Custom subdomain wordlist
python3 recon.py example.com --wordlist /path/to/subdomains.txt

# Skip web discovery
python3 recon.py 10.10.10.1 --skip-web

# Save to custom directory
python3 recon.py example.com --output ./my-results
```

## Options

| Flag | Default | Description |
|---|---|---|
| `--ports` | top1000 | `top100` / `top1000` (nmap's most frequent TCP ports), `wellknown` (1-1024), `common` (27 named services), `full` (1-65535), or a list/range such as `1-1000` or `22,80,8000-8100` |
| `--threads` | 100 | Number of concurrent threads |
| `--timeout` | 1.0 | Port scan timeout (seconds) |
| `--modules` | all | Modules: `ports`, `dns`, `subs`, `web`, `whois` |
| `--wordlist` | built-in | Custom subdomain wordlist |
| `--output` | ./reports | Output directory |
| `--no-color` | - | Disable colors |
| `--skip-web` | - | Skip web discovery |

## How false positives are reduced

- **Wildcard DNS**: before brute forcing, three random labels are resolved. If they resolve, any candidate that only resolves to those same IPs is dropped (a real subdomain that points to the wildcard IP will be dropped too).
- **Soft 404s and catch-all redirects**: for each live web base a random, non-existent path is requested first. A common path is only reported if its status differs from that baseline, or, for the same status, its body size or redirect target differs. Redirects are not followed, so `/admin -> /admin/` is shown as such.
- Header checks are case-insensitive.

## Output

- Color-coded terminal output
- JSON report with all findings
- TXT summary report
- Reports saved to `./reports/` by default (characters not valid in file names, such as `:` in IPv6 targets, are replaced with `_`)

## Requirements

- Python 3.8+ (Linux, macOS or Windows)
- No external dependencies
- Optional: `dig` (for DNS enum; falls back to `nslookup`), `whois` (for WHOIS lookup)

## Disclaimer

This tool is intended for authorized penetration testing and security assessments only. Always obtain proper authorization before scanning any target.

## License

GPL-3.0 (see [LICENSE](LICENSE))
