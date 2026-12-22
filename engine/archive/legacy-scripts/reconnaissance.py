#!/usr/bin/env python3
"""
recon.py — Pluggable passive & active recon orchestrator (Kali tools only).

Usage:
    python3 recon.py ./scope/hackerone_assets.txt

Output structure:
    output/
        <tool_name>/
            <sanitized_target>.txt
"""

import csv
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# ─── Config ───────────────────────────────────────────────────────────────────

OUTPUT_DIR = Path("output")
WORDLIST = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"
NMAP_TIMEOUT = 600  # seconds per target
MAX_WORKERS = 1     # set >1 for parallel (use with caution on scope)

# ─── Target parsing ───────────────────────────────────────────────────────────

def parse_targets(filepath: str) -> list[dict]:
    """Read CSV (list-of-lists) and normalize into target dicts."""
    targets = []
    with open(filepath, "r") as f:
        reader = csv.reader(f)
        for row in reader:
            raw = row[0].strip() if row else ""
            if not raw or raw.startswith("#"):
                continue
            is_wildcard = raw.startswith("*.")
            domain = raw.lstrip("*.")
            targets.append({
                "raw": raw,
                "domain": domain,
                "is_wildcard": is_wildcard,
            })
    return targets


def sanitize(name: str) -> str:
    """Make a safe filename from a target string."""
    return re.sub(r'[^a-zA-Z0-9._-]', '_', name)


def out_path(tool: str, target: str) -> Path:
    d = OUTPUT_DIR / tool
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{sanitize(target)}.txt"


def run(cmd: list[str], timeout: int = 300, **kwargs) -> str:
    """Run a command, capture stdout+stderr, return combined output."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        return (r.stdout + "\n" + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return f"[TIMEOUT after {timeout}s]"
    except FileNotFoundError:
        return f"[ERROR: {cmd[0]} not found]"
    except Exception as e:
        return f"[ERROR: {e}]"


def write_output(tool: str, target: str, content: str):
    path = out_path(tool, target)
    path.write_text(content)
    print(f"  ✓ {tool}/{sanitize(target)}.txt ({len(content.splitlines())} lines)")


# ─── Tool modules ─────────────────────────────────────────────────────────────
# Each function: (target: dict) -> None
# Write to its own output file. Add/remove freely.

def tool_subfinder(t: dict):
    """Passive subdomain enumeration via multiple public sources."""
    out = run(["subfinder", "-d", t["domain"], "-silent", "-all"])
    write_output("subfinder", t["raw"], out)


def tool_amass_passive(t: dict):
    """Deep passive enumeration (CT logs, DNS, OSINT sources)."""
    out = run(["amass", "enum", "-passive", "-d", t["domain"]], timeout=600)
    write_output("amass_passive", t["raw"], out)


def tool_amass_active(t: dict):
    """Active enumeration: brute force + recursive + cert grabbing."""
    cmd = ["amass", "enum", "-active", "-d", t["domain"],
           "-brute", "-w", WORDLIST,
           "-min-for-recursive", "5"]
    out = run(cmd, timeout=900)
    write_output("amass_active", t["raw"], out)


def tool_crtsh(t: dict):
    """Certificate Transparency via crt.sh API (no API key needed)."""
    domain = t["domain"]
    out = run([
        "curl", "-s", f"https://crt.sh/?q=%25.{domain}&output=json"
    ], timeout=60)
    # Parse JSON to extract unique names
    import json
    try:
        data = json.loads(out)
        names = set()
        for cert in data:
            for n in cert.get("name_value", "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n:
                    names.add(n)
        out = "\n".join(sorted(names))
    except Exception:
        pass  # keep raw output
    write_output("crtsh", t["raw"], out)


def tool_certspotter(t: dict):
    """Certificate Transparency via CertSpotter API."""
    domain = t["domain"]
    out = run([
        "curl", "-s",
        f"https://api.certspotter.com/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names"
    ], timeout=60)
    import json
    try:
        data = json.loads(out)
        names = set()
        for cert in data:
            for n in cert.get("dns_names", []):
                n = n.lower().lstrip("*.")
                if n:
                    names.add(n)
        out = "\n".join(sorted(names))
    except Exception:
        pass
    write_output("certspotter", t["raw"], out)


def tool_theharvester(t: dict):
    """OSINT: emails, subdomains, IPs, hosts from search engines & DNS."""
    out = run(["theHarvester", "-d", t["domain"], "-b", "all", "-f", "all"], timeout=300)
    write_output("theharvester", t["raw"], out)


def tool_dns_records(t: dict):
    """Full DNS record dump: A, AAAA, MX, TXT, NS, SOA, CAA, SPF, SRV."""
    records = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "CNAME"]
    domain = t["domain"]
    lines = []
    for rtype in records:
        result = run(["dig", "+short", "+noall", "+answer", rtype, domain])
        lines.append(f"=== {rtype} {domain} ===")
        lines.append(result if result else "(none)")
        lines.append("")
    write_output("dns_records", t["raw"], "\n".join(lines))


def tool_dnsrecon(t: dict):
    """DNS reconnaissance: standard, brute force, zone transfer, reverse."""
    domain = t["domain"]
    results = []

    # Standard DNS recon
    results.append("=== STANDARD ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "std"], timeout=120))

    # Brute force
    results.append("=== BRUTE FORCE ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "brute", "-D", WORDLIST], timeout=600))

    # Zone transfer
    results.append("=== AXFR ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "axfr"], timeout=60))

    # Reverse DNS on resolved IPs
    results.append("=== REVERSE ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "rev"], timeout=120))

    write_output("dnsrecon", t["raw"], "\n".join(results))


def tool_nmap(t: dict):
    """Stealth SYN scan + version detection + NSE scripts."""
    target = t["domain"]
    # SYN scan (stealth) + version + top 1000 ports + vuln scripts
    cmd = [
        "nmap",
        "-sS",                    # stealth SYN scan
        "-sV",                    # service version detection
        "-sC",                    # default NSE scripts
        "--script", "vuln",      # vulnerability detection scripts
        "-Pn",                    # skip host discovery (we know the target)
        "-T3",                    # normal timing (balance speed/stealth)
        "--max-retries", "2",
        "-oN", "-",               # output to stdout (we capture it)
        "-oX", "-",               # also XML to stderr for later parsing
        target
    ]
    out = run(cmd, timeout=NMAP_TIMEOUT)
    write_output("nmap", t["raw"], out)


def tool_whatweb(t: dict):
    """Web technology fingerprinting."""
    domain = t["domain"]
    out = run(["whatweb", f"https://{domain}", "--no-color"], timeout=60)
    write_output("whatweb", t["raw"], out)


def tool_wafw00f(t: dict):
    """WAF / DDoS protection detection."""
    domain = t["domain"]
    out = run(["wafw00f", f"https://{domain}", "--no-color"], timeout=60)
    write_output("wafw00f", t["raw"], out)


def tool_testssl(t: dict):
    """TLS/SSL configuration analysis (protocols, ciphers, heartbleed, etc)."""
    domain = t["domain"]
    out = run(["testssl.sh", "--quiet", "--noctls", f"{domain}:443"], timeout=300)
    write_output("testssl", t["raw"], out)


def tool_whois(t: dict):
    """Domain registration data."""
    domain = t["domain"]
    out = run(["whois", domain], timeout=30)
    write_output("whois", t["raw"], out)


def tool_urlscan(t: dict):
    """Passive URL scan results (screenshots, IPs, tech, hashes)."""
    domain = t["domain"]
    out = run([
        "curl", "-s",
        f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
    ], timeout=30)
    write_output("urlscan", t["raw"], out)


def tool_dig_reverse(t: dict):
    """Reverse DNS lookups for IPs found in A/AAAA records."""
    domain = t["domain"]
    # Get IPs first
    a_out = run(["dig", "+short", "A", domain])
    aaaa_out = run(["dig", "+short", "AAAA", domain])
    ips = [ip for ip in (a_out + aaaa_out).splitlines() if ip.strip()]
    lines = []
    for ip in ips:
        ip = ip.strip()
        rev = run(["dig", "+short", "-x", ip])
        lines.append(f"{ip} -> {rev if rev else '(no PTR)'}")
    write_output("dig_reverse", t["raw"], "\n".join(lines) if lines else "(no IPs found)")


# ─── Registry ─────────────────────────────────────────────────────────────────
# Add or remove tools here. Order = execution order.

TOOLS = [
    # ── Passive (no packets to target) ──
    ("subfinder",       tool_subfinder),
    ("amass_passive",   tool_amass_passive),
    ("crtsh",           tool_crtsh),
    ("certspotter",     tool_certspotter),
    ("theharvester",    tool_theharvester),
    ("whois",           tool_whois),
    ("urlscan",         tool_urlscan),

    # ── Active (queries target directly) ──
    ("dns_records",     tool_dns_records),
    ("dig_reverse",     tool_dig_reverse),
    ("dnsrecon",        tool_dnsrecon),
    ("amass_active",    tool_amass_active),
    ("nmap",            tool_nmap),
    ("whatweb",         tool_whatweb),
    ("wafw00f",         tool_wafw00f),
    ("testssl",         tool_testssl),
]

# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <targets_csv>")
        sys.exit(1)

    filepath = sys.argv[1]
    targets = parse_targets(filepath)
    print(f"[*] {len(targets)} target(s) loaded from {filepath}")
    print(f"[*] {len(TOOLS)} tools registered\n")

    for i, t in enumerate(targets, 1):
        print(f"[{i}/{len(targets)}] {t['raw']}")
        for tool_name, tool_fn in TOOLS:
            print(f"  → {tool_name} ...", end=" ", flush=True)
            start = time.time()
            try:
                tool_fn(t)
            except Exception as e:
                write_output(tool_name, t["raw"], f"[EXCEPTION: {e}]")
            elapsed = time.time() - start
            print(f"({elapsed:.1f}s)")
        print()

    print("[*] Done. Results in ./output/")


if __name__ == "__main__":
    main()   