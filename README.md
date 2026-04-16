# Recon Tool

![Python](https://img.shields.io/badge/Python_3-3776AB?style=flat-square&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Automated reconnaissance and enumeration tool for authorized pentesting engagements. Pure Python 3, no external dependencies.

## Modules

| Module | Description |
|---|---|
| **Target Resolution** | DNS resolution, reverse DNS, additional IPs |
| **Port Scan** | Multi-threaded TCP port scanning with banner grabbing |
| **DNS Enumeration** | A, AAAA, MX, NS, TXT, CNAME, SOA records + zone transfer attempt |
| **Subdomain Enum** | Dictionary-based subdomain discovery (100+ built-in entries) |
| **Web Discovery** | HTTP headers, security headers check, common paths (robots.txt, .git, .env, admin...) |
| **WHOIS** | Domain/IP registration data |

## Usage

```bash
# Full scan
python3 recon.py example.com

# Quick scan - common ports only
python3 recon.py example.com --ports common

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
| `--ports` | top1000 | Port range: `top1000`, `common`, `full`, `1-1000`, `80,443` |
| `--threads` | 100 | Number of concurrent threads |
| `--timeout` | 1.0 | Port scan timeout (seconds) |
| `--modules` | all | Modules: `ports`, `dns`, `subs`, `web`, `whois` |
| `--wordlist` | built-in | Custom subdomain wordlist |
| `--output` | ./reports | Output directory |
| `--no-color` | - | Disable colors |
| `--skip-web` | - | Skip web discovery |

## Output

- Color-coded terminal output
- JSON report with all findings
- TXT summary report
- Reports saved to `./reports/` by default

## Requirements

- Python 3.6+
- No external dependencies
- Optional: `dig` (for DNS enum), `whois` (for WHOIS lookup)

## Disclaimer

This tool is intended for authorized penetration testing and security assessments only. Always obtain proper authorization before scanning any target.

## License

MIT
