#!/usr/bin/env python3
"""
vuln_assessment.py — Vulnerability assessment orchestrator for responsible disclosure.
Recon is a MEANS. Vuln detection is the END.

Pipeline:
  passive  →  dns  →  nmap  →  http  →  discover  →  vuln  →  correlate

Tools used (all Kali):
  amass, subfinder, theHarvester, dnsx, dnsrecon,
  nmap, httpx, whatweb,
  ffuf, arjun, gobuster, dirsearch,
  nuclei, nikto, wpscan, sqlmap, subjack, testssl.sh

Usage:
  python3 vuln_assessment.py -f subs.txt -d example.com -o ./report/
  python3 vuln_assessment.py -f subs.txt -d example.com --phase vuln,correlate
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# ─── CONFIG ───────────────────────────────────────────────────────────────────

@dataclass
class Config:
    domain: str
    subs_file: str
    output_dir: str = "./report"
    # Stealth
    nmap_timing: str = "-T3"
    nmap_ports: str = "80,443,8080,8443,8888,3000,5000,9090,22,25,53,110,143,389,636,3306,5432,6379,8081,8082,8090,9200,9300"
    httpx_rate_limit: int = 10
    httpx_threads: int = 10
    nuclei_rate_limit: int = 10
    nuclei_threads: int = 10
    sqlmap_rate: str = "10"       # requests/sec
    sqlmap_threads: int = 4
    ffuf_rate: int = 5
    gobuster_rate: int = 10
    phase_delay: int = 15
    tool_timeout: int = 600
    # Nuclei template categories (comprehensive)
    nuclei_templates: list = field(default_factory=lambda: [
        "http/takeovers/",
        "http/misconfiguration/",
        "http/exposures/",
        "http/technologies/",
        "http/cves/",
        "http/secrets/",
        "http/headers/",
        "http/injection/",
        "http/ssl/",
        "http/vulnerabilities/",
        "http/backdoors/",
        "http/analyzers/",
        "dns/",
    ])
    # Nuclei tags to auto-apply from httpx/whatweb tech detection
    nuclei_extra_tags: list = field(default_factory=lambda: [])
    # Wordlists (Kali default paths)
    ffuf_params_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
    gobuster_wordlist: str = "/usr/share/wordlists/dirb/common.txt"
    dirsearch_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
    arjun_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
    # Run sqlmap only if params found
    run_sqlmap: bool = True
    # Run subjack for subdomain takeover
    run_subjack: bool = True
    # TLS audit
    run_testssl: bool = True
    # WordPress
    run_wpscan: bool = True


# ─── TOOL RUNNER ──────────────────────────────────────────────────────────────

class ToolRunner:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.tool_log: list[dict] = []

    def run(self, cmd: list[str], tool_name: str, phase: str,
            json_output: bool = False, timeout: Optional[int] = None) -> dict:
        timeout = timeout or self.cfg.tool_timeout
        cmd_str = " ".join(shlex.quote(c) for c in cmd)
        print(f"  [RUN] {tool_name}: {cmd_str[:120]}{'...' if len(cmd_str) > 120 else ''}")

        start = time.time()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            duration = time.time() - start
        except subprocess.TimeoutExpired:
            duration = time.time() - start
            result = {"tool": tool_name, "phase": phase, "cmd": cmd_str,
                      "stdout": "", "stderr": f"TIMEOUT after {timeout}s",
                      "returncode": -1, "json": None, "duration": duration}
            self.tool_log.append(result)
            print(f"  [!] {tool_name} timed out")
            return result
        except FileNotFoundError:
            duration = time.time() - start
            result = {"tool": tool_name, "phase": phase, "cmd": cmd_str,
                      "stdout": "", "stderr": f"Binary not found: {cmd[0]}",
                      "returncode": -2, "json": None, "duration": duration}
            self.tool_log.append(result)
            print(f"  [!] {tool_name} not found in PATH")
            return result

        duration = time.time() - start
        parsed_json = None
        if json_output:
            parsed_json = self._try_parse_json(proc.stdout)

        result = {
            "tool": tool_name, "phase": phase, "cmd": cmd_str,
            "stdout": proc.stdout, "stderr": proc.stderr,
            "returncode": proc.returncode, "json": parsed_json,
            "duration": duration,
        }
        self.tool_log.append(result)
        status = "OK" if proc.returncode == 0 else f"exit={proc.returncode}"
        print(f"  [✓] {tool_name} ({duration:.1f}s) [{status}]")
        return result

    def _try_parse_json(self, text: str):
        text = text.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        items = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return items if items else None


# ─── PHASE 1: PASSIVE SUBDOMAIN ENUM ──────────────────────────────────────────

def phase_passive(cfg: Config, runner: ToolRunner, out_dir: Path) -> set[str]:
    print("\n" + "=" * 60)
    print("[Phase 1] Passive subdomain enumeration")
    print("=" * 60)
    subs = set()

    # amass
    amass_dir = out_dir / "amass"
    amass_dir.mkdir(parents=True, exist_ok=True)
    runner.run(["amass", "enum", "-d", cfg.domain,
                "-oA", str(amass_dir / "amass_out"), "-dir", str(amass_dir)],
               "amass", "passive")
    for f in amass_dir.iterdir():
        if "dns" in f.name.lower() and f.suffix == ".txt":
            subs.update(_read_lines(f))
            break

    # subfinder
    subfinder_out = out_dir / "subfinder.txt"
    runner.run(["subfinder", "-d", cfg.domain, "-silent", "-o", str(subfinder_out)],
               "subfinder", "passive")
    if subfinder_out.exists():
        subs.update(_read_lines(subfinder_out))

    # theHarvester
    th_dir = out_dir / "theharvester"
    th_dir.mkdir(parents=True, exist_ok=True)
    runner.run(["theHarvester", "-d", cfg.domain, "-b", "all", "-f", str(th_dir)],
               "theHarvester", "passive")
    for f in th_dir.iterdir():
        if f.suffix == ".json":
            try:
                data = json.loads(f.read_text())
                for row in data.get("harvest", []):
                    if row.get("type") == "subdomain":
                        subs.add(row["value"].lower())
            except (json.JSONDecodeError, KeyError):
                pass

    # Merge with user file
    subs.update(_read_lines(Path(cfg.subs_file)))
    subs = {s for s in subs if s.lower().endswith(cfg.domain.lower())}

    merged = out_dir / "all_subdomains.txt"
    merged.write_text("\n".join(sorted(subs)) + "\n")
    print(f"  Total: {len(subs)} subdomains")
    return subs


# ─── PHASE 2: DNS ─────────────────────────────────────────────────────────────

def phase_dns(cfg: Config, runner: ToolRunner, out_dir: Path, subs: set[str]) -> set[str]:
    print("\n" + "=" * 60)
    print("[Phase 2] DNS resolution + record enumeration")
    print("=" * 60)
    subs_file = out_dir / "all_subdomains.txt"
    new_subs = set()

    # dnsx (CNAME chains, JSONL)
    dnsx_out = out_dir / "dnsx.jsonl"
    runner.run(["dnsx", "-l", str(subs_file), "-silent", "-json", "-cname", "-resp", "-o", str(dnsx_out)],
               "dnsx", "dns")
    if dnsx_out.exists():
        for line in dnsx_out.read_text().splitlines():
            try:
                entry = json.loads(line.strip())
                cname = entry.get("cname", "")
                if cname and cname.lower().endswith(cfg.domain.lower()):
                    new_subs.add(cname.lower())
            except json.JSONDecodeError:
                continue

    # dnsrecon (full records)
    dnsrecon_dir = out_dir / "dnsrecon"
    dnsrecon_dir.mkdir(parents=True, exist_ok=True)
    for sub in sorted(subs):
        out_file = dnsrecon_dir / f"{sub.replace('.', '_')}.txt"
        runner.run(["dnsrecon", "-t", "std", "-d", sub, "-o", str(out_file)],
                   "dnsrecon", "dns", timeout=60)
        if out_file.exists():
            for m in re.findall(r'([a-zA-Z0-9\-]+\.' + re.escape(cfg.domain) + r')', out_file.read_text()):
                if m.lower() not in subs:
                    new_subs.add(m.lower())
        time.sleep(0.5)

    if new_subs:
        subs.update(new_subs)
        subs_file.write_text("\n".join(sorted(subs)) + "\n")
        print(f"  +{len(new_subs)} new from DNS")
    return subs


# ─── PHASE 3: NMAP (ports + services + vuln scripts) ──────────────────────────

def phase_nmap(cfg: Config, runner: ToolRunner, out_dir: Path, subs: set[str]) -> dict:
    print("\n" + "=" * 60)
    print("[Phase 3] Port scan + service versions + NSE vuln scripts (nmap)")
    print("=" * 60)
    nmap_out = out_dir / "nmap"
    nmap_out.mkdir(parents=True, exist_ok=True)
    results = {}

    for sub in sorted(subs):
        prefix = str(nmap_out / sub.replace(".", "_"))
        # -sV: versions, --script vuln: NSE vulnerability scripts
        cmd = [
            "nmap", cfg.nmap_timing,
            "-sV",
            "--script", "vuln",
            "-p", cfg.nmap_ports,
            "-oJ", prefix + ".json",
            "-oX", prefix + ".xml",
            sub,
        ]
        runner.run(cmd, "nmap", "nmap", timeout=300)

        json_file = Path(prefix + ".json")
        if json_file.exists():
            try:
                data = json.loads(json_file.read_text())
                results[sub] = data
                hosts = data.get("nmap-run", {}).get("scan", {}).get("hosts", [])
                for host in hosts:
                    ports = host.get("ports", [])
                    open_ports = [p["portid"] for p in ports if p.get("state") == "open"]
                    vuln_scripts = []
                    for p in ports:
                        for s in p.get("script", []):
                            if s.get("id") in ("ssl-cert", "ssl-enum-ciphers", "smtp-enum",
                                               "smb-vuln-ms17-010", "http-enum", "http-headers",
                                               "http-open-proxy", "http-sts", "http-server-header"):
                                vuln_scripts.append(s.get("id"))
                    if open_ports:
                        print(f"    {sub}: ports={open_ports} vuln_scripts={vuln_scripts[:5]}")
            except json.JSONDecodeError:
                pass
        time.sleep(2)

    return results


# ─── PHASE 4: HTTP PROBING + TECH FINGERPRINTING ──────────────────────────────

def phase_http(cfg: Config, runner: ToolRunner, out_dir: Path, subs: set[str]) -> dict:
    print("\n" + "=" * 60)
    print("[Phase 4] HTTP probing + technology fingerprinting")
    print("=" * 60)
    subs_file = out_dir / "all_subdomains.txt"
    httpx_out = out_dir / "httpx.jsonl"

    cmd = [
        "httpx", "-l", str(subs_file),
        "-silent", "-sc", "-title", "-server",
        "-td", "-ip", "-cdn", "-tech",
        "-json", "-rl", str(cfg.httpx_rate_limit),
        "-t", str(cfg.httpx_threads), "-timeout", "10",
        "-o", str(httpx_out),
    ]
    runner.run(cmd, "httpx", "http")

    http_results = {}
    live_hosts = set()
    if httpx_out.exists():
        for line in httpx_out.read_text().splitlines():
            try:
                entry = json.loads(line.strip())
                url = entry.get("url", "").lower()
                host = re.sub(r'^https?://', '', url).split('/')[0]
                http_results[host] = entry
                if entry.get("status_code", 0) >= 200:
                    live_hosts.add(host)
            except json.JSONDecodeError:
                continue

    live_file = out_dir / "live_hosts.txt"
    live_file.write_text("\n".join(sorted(live_hosts)) + "\n")
    print(f"  Live: {len(live_hosts)} / {len(subs)}")

    # whatweb for deeper fingerprinting
    if live_hosts:
        whatweb_out = out_dir / "whatweb.txt"
        runner.run(["whatweb", "--url-file", str(live_file),
                    "--output-file", str(whatweb_out), "--no-color", "-F"],
                   "whatweb", "http", timeout=300)

    return http_results


# ─── PHASE 5: SURFACE DISCOVERY (params + paths) ──────────────────────────────

def phase_discover(cfg: Config, runner: ToolRunner, out_dir: Path,
                   live_hosts: set[str]) -> dict:
    """
    Discovers hidden parameters (ffuf, arjun) and paths (gobuster, dirsearch).
    This FEEDS the vuln phase — more surface = more vulns found.
    """
    print("\n" + "=" * 60)
    print("[Phase 5] Attack surface discovery (params + paths)")
    print("=" * 60)

    discovered = {"params": {}, "paths": {}}
    live_file = out_dir / "live_hosts.txt"

    for host in sorted(live_hosts):
        base = f"https://{host}"
        host_dir = out_dir / "discover" / host
        host_dir.mkdir(parents=True, exist_ok=True)
        host_params = set()
        host_paths = set()

        # --- ffuf: hidden parameter discovery ---
        ffuf_out = host_dir / "ffuf_params.txt"
        cmd = [
            "ffuf",
            "-u", f"{base}/FUZZ",
            "-H", "Accept: application/json, text/plain, */*",
            "-H", "Content-Type: application/x-www-form-urlencoded",
            "-X", "POST",
            "-d", "FUZZ=1",
            "-w", cfg.ffuf_params_wordlist,
            "-fs", "3",          # filter by size (avoid 404s)
            "-mc", "200,301,302,401,403,500",
            "-rl", str(cfg.ffuf_rate),
            "-t", "5",
            "-o", str(host_dir / "ffuf_params.json"),
            "-of", "json",
        ]
        runner.run(cmd, "ffuf", "discover", timeout=300)
        # Parse ffuf JSON output
        ffuf_json = host_dir / "ffuf_params.json"
        if ffuf_json.exists():
            try:
                data = json.loads(ffuf_json.read_text())
                for result in data.get("results", []):
                    param = result.get("input", {}).get("FUZZ", "")
                    if param:
                        host_params.add(param)
            except json.JSONDecodeError:
                pass

        # --- arjun: parameter discovery (different engine) ---
        arjun_out = host_dir / "arjun.txt"
        cmd = [
            "arjun",
            "-u", base,
            "-i", "0",           # info level (less verbose)
            "-w", cfg.arjun_wordlist,
            "-t", "3",
            "-d", "2",           # depth
        ]
        runner.run(cmd, "arjun", "discover", timeout=300)
        # arjun prints found params to stdout; parse from result
        # (arjun doesn't have a clean file output, parse stdout)
        # For now, ffuf is the primary; arjun is secondary confirmation

        # --- gobuster: path/directory discovery ---
        gobuster_out = host_dir / "gobuster.txt"
        cmd = [
            "gobuster", "dir",
            "-u", base,
            "-w", cfg.gobuster_wordlist,
            "-x", "php,asp,aspx,html,txt,json,xml,yml,yaml,conf,ini,env,bak,old,zip,tar,gz,sql,log",
            "-t", "10",
            "-rl", str(cfg.gobuster_rate),
            "-b", "403,404,500,501,503",  # exclude these status codes
            "-o", str(gobuster_out),
        ]
        runner.run(cmd, "gobuster", "discover", timeout=600)
        if gobuster_out.exists():
            for line in gobuster_out.read_text().splitlines():
                if "http" in line.lower():
                    path = re.search(r'(/[\w\-\./]+)', line)
                    if path:
                        host_paths.add(path.group(1))

        # --- dirsearch: secondary path discovery (different wordlist/engine) ---
        dirsearch_out = host_dir / "dirsearch.txt"
        cmd = [
            "dirsearch",
            "-u", base,
            "-w", cfg.dirsearch_wordlist,
            "-e", "php,asp,aspx,html,txt,json,xml,yml,env,bak,zip,sql,log",
            "--random-agent",
            "--timeout", "10",
            "-o", str(dirsearch_out),
            "-f", "txt",
        ]
        runner.run(cmd, "dirsearch", "discover", timeout=600)
        if dirsearch_out.exists():
            for line in dirsearch_out.read_text().splitlines():
                if "http" in line.lower():
                    path = re.search(r'(/[\w\-\./]+)', line)
                    if path:
                        host_paths.add(path.group(1))

        if host_params:
            discovered["params"][host] = sorted(host_params)
            print(f"    {host}: {len(host_params)} params → {sorted(host_params)[:8]}")
        if host_paths:
            discovered["paths"][host] = sorted(host_paths)
            print(f"    {host}: {len(host_paths)} paths")

        time.sleep(3)

    # Save for vuln phase
    discover_file = out_dir / "discovered_surface.json"
    discover_file.write_text(json.dumps(discovered, indent=2))
    return discovered


# ─── PHASE 6: VULNERABILITY ASSESSMENT (CORE) ─────────────────────────────────

def phase_vuln(cfg: Config, runner: ToolRunner, out_dir: Path,
               subs: set[str], http_results: dict, discovered: dict) -> list[dict]:
    """
    The heart of the script. Multi-engine vuln detection:
      - nuclei (all categories, tech-tagged)
      - nmap NSE vuln scripts (already run in phase 3, parsed here)
      - nikto (secondary web engine)
      - wpscan (if WordPress)
      - sqlmap (on discovered params)
      - subjack (subdomain takeover)
      - testssl.sh (TLS protocol vulns)
    """
    print("\n" + "=" * 60)
    print("[Phase 6] VULNERABILITY ASSESSMENT (multi-engine)")
    print("=" * 60)

    findings = []
    subs_file = out_dir / "all_subdomains.txt"
    live_file = out_dir / "live_hosts.txt"
    live_hosts = _read_lines(live_file) if live_file.exists() else set(subs)

    # ─── 6a: nuclei (primary, all categories) ───
    print("\n  [6a] nuclei — full template set")
    for tmpl in cfg.nuclei_templates:
        safe_name = tmpl.strip("/").replace("/", "_")
        nuclei_out = out_dir / "vuln" / f"nuclei_{safe_name}.jsonl"
        nuclei_out.parent.mkdir(parents=True, exist_ok=True)

        cmd = [
            "nuclei",
            "-l", str(subs_file),
            "-t", tmpl,
            "-json",
            "-rl", str(cfg.nuclei_rate_limit),
            "-c", str(cfg.nuclei_threads),
            "-timeout", "10",
            "-retries", "1",
            "-o", str(nuclei_out),
        ]
        runner.run(cmd, f"nuclei[{tmpl}]", "vuln", timeout=900)

        if nuclei_out.exists():
            for line in nuclei_out.read_text().splitlines():
                try:
                    entry = json.loads(line.strip())
                    findings.append({
                        "source": "nuclei",
                        "template_id": entry.get("template-id", ""),
                        "title": entry.get("info", {}).get("name", ""),
                        "severity": entry.get("info", {}).get("severity", "unknown"),
                        "cvss": entry.get("info", {}).get("cvss", {}).get("score", ""),
                        "cve": _extract_cves(entry.get("info", {}).get("references", [])),
                        "host": entry.get("host", ""),
                        "matched_at": entry.get("matched-at", ""),
                        "evidence": entry.get("matcher-name", ""),
                        "raw": entry,
                    })
                except json.JSONDecodeError:
                    continue

    # ─── 6b: nmap NSE vuln scripts (parse from phase 3) ───
    print("\n  [6b] nmap NSE vuln scripts (parsing phase 3 output)")
    nmap_dir = out_dir / "nmap"
    if nmap_dir.exists():
        for json_file in nmap_dir.glob("*.json"):
            try:
                data = json.loads(json_file.read_text())
                hosts = data.get("nmap-run", {}).get("scan", {}).get("hosts", [])
                for host in hosts:
                    hostname = host.get("hostnames", [{}])[0].get("name", json_file.stem)
                    for port in host.get("ports", []):
                        for script in port.get("script", []):
                            sid = script.get("id", "")
                            if "vuln" in sid or "ms17" in sid or "ssl-" in sid:
                                output = script.get("output", "")
                                findings.append({
                                    "source": "nmap-nse",
                                    "template_id": sid,
                                    "title": f"NSE: {sid} on port {port.get('portid')}",
                                    "severity": _nmap_severity(sid),
                                    "cvss": "",
                                    "cve": _extract_cves_from_text(output),
                                    "host": hostname,
                                    "matched_at": f"port/{port.get('portid')}",
                                    "evidence": output[:500],
                                    "raw": script,
                                })
            except json.JSONDecodeError:
                continue

    # ─── 6c: nikto (secondary web engine) ───
    print("\n  [6c] nikto — secondary web vuln scan")
    nikto_dir = out_dir / "vuln" / "nikto"
    nikto_dir.mkdir(parents=True, exist_ok=True)
    for host in sorted(live_hosts):
        out_file = nikto_dir / f"{host.replace('.', '_')}.csv"
        cmd = [
            "nikto", "-h", f"https://{host}",
            "-Format", "csv",
            "-output", str(out_file),
            "-maxtime", "60s",
            "-Tuning", "123456789",  # all checks
        ]
        runner.run(cmd, "nikto", "vuln", timeout=120)
        if out_file.exists():
            for line in out_file.read_text().splitlines()[1:]:
                parts = line.split(",", 4)
                if len(parts) >= 4:
                    findings.append({
                        "source": "nikto",
                        "template_id": parts[0],
                        "title": parts[3] if len(parts) > 3 else parts[0],
                        "severity": "medium",
                        "cvss": "",
                        "cve": "",
                        "host": host,
                        "matched_at": parts[1] if len(parts) > 1 else "",
                        "evidence": parts[4] if len(parts) > 4 else "",
                        "raw": line,
                    })
        time.sleep(1)

    # ─── 6d: wpscan (if WordPress detected) ───
    if cfg.run_wpscan:
        wp_hosts = [h for h, d in http_results.items()
                    if "wordpress" in str(d.get("technology", "")).lower()
                    or "wp-content" in str(d.get("title", "")).lower()
                    or "wp-includes" in str(d.get("url", "")).lower()]
        if wp_hosts:
            print(f"\n  [6d] wpscan — WordPress on {wp_hosts}")
            wpscan_dir = out_dir / "vuln" / "wpscan"
            wpscan_dir.mkdir(parents=True, exist_ok=True)
            for host in wp_hosts:
                out_file = wpscan_dir / f"{host.replace('.', '_')}.json"
                cmd = [
                    "wpscan", "--url", f"https://{host}",
                    "--json", str(out_file),
                    "--plugins-all", "--themes-all",
                    "--enumerate", "u,tt,vp",
                    "--random-user-agent",
                ]
                runner.run(cmd, "wpscan", "vuln", timeout=600)
                if out_file.exists():
                    try:
                        data = json.loads(out_file.read_text())
                        for vuln in data.get("vulnerabilities", []):
                            findings.append({
                                "source": "wpscan",
                                "template_id": vuln.get("id", ""),
                                "title": vuln.get("title", ""),
                                "severity": vuln.get("severity", "unknown"),
                                "cvss": vuln.get("cvss", ""),
                                "cve": vuln.get("references", [{}])[0].get("cve", "") if vuln.get("references") else "",
                                "host": host,
                                "matched_at": vuln.get("vulnerable_version", ""),
                                "evidence": vuln.get("description", "")[:300],
                                "raw": vuln,
                            })
                    except json.JSONDecodeError:
                        pass

    # ─── 6e: sqlmap (on discovered params) ───
    if cfg.run_sqlmap and discovered.get("params"):
        print("\n  [6e] sqlmap — testing discovered parameters")
        sqlmap_dir = out_dir / "vuln" / "sqlmap"
        sqlmap_dir.mkdir(parents=True, exist_ok=True)
        for host, params in discovered["params"].items():
            if not params:
                continue
            for param in params[:10]:  # limit to 10 params per host
                out_file = sqlmap_dir / f"{host.replace('.', '_')}_{param.replace('[]','')}.txt"
                cmd = [
                    "sqlmap",
                    "-u", f"https://{host}/?{param}=1",
                    "--batch",
                    "--level", "2",
                    "--risk", "1",
                    "--random-agent",
                    "--rate", cfg.sqlmap_rate,
                    "--threads", str(cfg.sqlmap_threads),
                    "--output-dir", str(sqlmap_dir),
                    "--forms",
                ]
                result = runner.run(cmd, "sqlmap", "vuln", timeout=600)
                # sqlmap prints "sqlmap identified the following injection point(s)"
                if "injection point" in result.get("stdout", "").lower():
                    findings.append({
                        "source": "sqlmap",
                        "template_id": "sqli",
                        "title": f"SQL Injection via parameter '{param}'",
                        "severity": "critical",
                        "cvss": "9.8",
                        "cve": "",
                        "host": host,
                        "matched_at": f"?{param}=",
                        "evidence": result["stdout"][:500],
                        "raw": result["stdout"],
                    })
                time.sleep(2)

    # ─── 6f: subjack (subdomain takeover) ───
    if cfg.run_subjack:
        print("\n  [6f] subjack — subdomain takeover")
        subjack_out = out_dir / "vuln" / "subjack.txt"
        cmd = [
            "subjack",
            "-c", str(subs_file),
            "-t", "10",
            "-o", str(subjack_out),
        ]
        runner.run(cmd, "subjack", "vuln", timeout=600)
        if subjack_out.exists():
            for line in subjack_out.read_text().splitlines():
                if "possible takeover" in line.lower() or "takeover" in line.lower():
                    host = line.split()[0] if line else ""
                    findings.append({
                        "source": "subjack",
                        "template_id": "subdomain-takeover",
                        "title": f"Subdomain takeover: {host}",
                        "severity": "high",
                        "cvss": "8.1",
                        "cve": "",
                        "host": host,
                        "matched_at": "",
                        "evidence": line,
                        "raw": line,
                    })

    # ─── 6g: testssl.sh (TLS protocol vulns) ───
    if cfg.run_testssl:
        print("\n  [6g] testssl.sh — TLS protocol audit")
        testssl_dir = out_dir / "vuln" / "testssl"
        testssl_dir.mkdir(parents=True, exist_ok=True)
        for host in sorted(live_hosts):
            json_file = testssl_dir / f"{host.replace('.', '_')}.json"
            cmd = ["testssl.sh", "--jsonfile", str(json_file), "--progress", host]
            runner.run(cmd, "testssl.sh", "vuln", timeout=180)
            if json_file.exists():
                try:
                    data = json.loads(json_file.read_text())
                    tests = data if isinstance(data, list) else [data]
                    for test in tests:
                        rc = test.get("return_code", 0)
                        if rc in (3, 4):  # 3=error, 4=warning (vuln)
                            findings.append({
                                "source": "testssl",
                                "template_id": test.get("test", ""),
                                "title": f"TLS: {test.get('test', '')} — {test.get('result', '')}",
                                "severity": "high" if rc == 3 else "medium",
                                "cvss": "",
                                "cve": "",
                                "host": host,
                                "matched_at": test.get("test", ""),
                                "evidence": test.get("result", "")[:300],
                                "raw": test,
                            })
                except json.JSONDecodeError:
                    pass
            time.sleep(2)

    print(f"\n  Total raw findings: {len(findings)}")
    return findings


# ─── PHASE 7: CORRELATION + DISCLOSURE REPORT ─────────────────────────────────

def phase_correlate(cfg: Config, runner: ToolRunner, out_dir: Path,
                    findings: list[dict]) -> dict:
    """
    Deduplicate, cross-validate, score, and format for responsible disclosure.
    """
    print("\n" + "=" * 60)
    print("[Phase 7] Correlation + disclosure report generation")
    print("=" * 60)

    # Deduplicate: same host + same vuln type from different tools = 1 finding
    # with higher confidence
    correlated = {}
    for f in findings:
        key = (f["host"].lower(), f["template_id"].lower() or f["title"].lower()[:50])
        if key not in correlated:
            correlated[key] = {
                **f,
                "sources": [f["source"]],
                "confidence": 1,
            }
        else:
            correlated[key]["sources"].append(f["source"])
            correlated[key]["confidence"] += 1

    # Score: multi-tool agreement increases confidence
    for f in correlated.values():
        if len(f["sources"]) >= 2:
            f["confidence"] = "high"
        elif f["severity"] in ("critical", "high"):
            f["confidence"] = "medium"
        else:
            f["confidence"] = "low"

    # Sort by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
    sorted_findings = sorted(correlated.values(), key=lambda x: sev_order.get(x["severity"], 5))

    # Format for disclosure
    disclosure = []
    for i, f in enumerate(sorted_findings, 1):
        disclosure.append({
            "id": f"VA-{i:04d}",
            "title": f["title"],
            "severity": f["severity"],
            "cvss_score": f.get("cvss", ""),
            "cve": f.get("cve", ""),
            "affected_host": f["host"],
            "affected_endpoint": f.get("matched_at", ""),
            "confidence": f["confidence"],
            "detected_by": f["sources"],
            "description": f["title"],
            "reproduction": _build_repro(f),
            "impact": _build_impact(f["severity"], f["title"]),
            "evidence": f.get("evidence", ""),
        })

    # Summary
    summary = {
        "total": len(disclosure),
        "by_severity": {},
        "by_source": {},
        "by_host": {},
    }
    for f in disclosure:
        summary["by_severity"][f["severity"]] = summary["by_severity"].get(f["severity"], 0) + 1
        for src in f["detected_by"]:
            summary["by_source"][src] = summary["by_source"].get(src, 0) + 1
        summary["by_host"][f["affected_host"]] = summary["by_host"].get(f["affected_host"], 0) + 1

    # Write disclosure report
    report = {
        "target": cfg.domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "assessment_type": "Vulnerability Assessment for Responsible Disclosure",
        "summary": summary,
        "findings": disclosure,
        "tool_execution_log": runner.tool_log,
    }

    report_file = out_dir / "disclosure_report.json"
    report_file.write_text(json.dumps(report, indent=2, default=str))

    # Also write a human-readable markdown report
    md_file = out_dir / "disclosure_report.md"
    _write_markdown_report(report, md_file)

    print(f"\n  Disclosure-ready findings: {len(disclosure)}")
    for sev in ["critical", "high", "medium", "low"]:
        count = summary["by_severity"].get(sev, 0)
        if count:
            print(f"    {sev:10s}: {count}")
    print(f"  Report: {md_file}")

    return report


# ─── REPORT HELPERS ───────────────────────────────────────────────────────────

def _build_repro(f: dict) -> str:
    """Generate reproduction steps from finding data."""
    host = f.get("host", "")
    endpoint = f.get("matched_at", "/")
    source = f.get("source", "")
    steps = [f"1. Navigate to https://{host}{endpoint}"]
    if source == "sqlmap":
        steps.append(f"2. The parameter is injectable. Use sqlmap: sqlmap -u 'https://{host}{endpoint}' --batch")
    elif source == "nuclei":
        steps.append(f"2. Detected via nuclei template: {f.get('template_id', '')}")
        steps.append(f"3. Matcher: {f.get('evidence', '')}")
    elif source == "subjack":
        steps.append(f"2. CNAME points to a deprovisioned service. Claim the resource to confirm.")
    elif source == "testssl":
        steps.append(f"2. Run: testssl.sh {host}")
    elif source == "nmap-nse":
        steps.append(f"2. Run: nmap -p {endpoint} --script {f.get('template_id', 'vuln')} {host}")
    return "\n".join(steps)


def _build_impact(severity: str, title: str) -> str:
    impacts = {
        "critical": "Full compromise of the target system or data breach possible.",
        "high": "Significant data exposure, privilege escalation, or service disruption.",
        "medium": "Partial information disclosure or limited attacker capability.",
        "low": "Minor information disclosure; requires chaining for exploitation.",
        "info": "Informational finding; no direct exploitability.",
    }
    base = impacts.get(severity, "See evidence.")
    return f"{base}\n\nSpecific: {title}"


def _nmap_severity(script_id: str) -> str:
    if "ms17" in script_id or "vuln" in script_id:
        return "high"
    if "ssl-" in script_id:
        return "medium"
    return "low"


def _extract_cves(refs: list) -> str:
    if not refs:
        return ""
    for r in refs:
        if isinstance(r, str) and "CVE-" in r:
            return r
    return ""


def _extract_cves_from_text(text: str) -> str:
    m = re.search(r'CVE-\d{4}-\d+', text)
    return m.group(0) if m else ""


def _write_markdown_report(report: dict, path: Path):
    lines = [
        f"# Vulnerability Assessment Report",
        f"",
        f"**Target:** {report['target']}",
        f"**Date:** {report['timestamp']}",
        f"**Type:** Responsible Disclosure",
        f"",
        f"## Summary",
        f"",
        f"| Severity | Count |",
        f"|----------|-------|",
    ]
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = report["summary"]["by_severity"].get(sev, 0)
        if count:
            lines.append(f"| {sev} | {count} |")

    lines.append(f"\n**Total findings:** {report['summary']['total']}\n")
    lines.append(f"## Findings\n")

    for f in report["findings"]:
        lines.append(f"### {f['id']}: {f['title']}")
        lines.append(f"")
        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        lines.append(f"| Severity | **{f['severity']}** |")
        if f["cvss_score"]:
            lines.append(f"| CVSS | {f['cvss_score']} |")
        if f["cve"]:
            lines.append(f"| CVE | {f['cve']} |")
        lines.append(f"| Host | `{f['affected_host']}` |")
        if f["affected_endpoint"]:
            lines.append(f"| Endpoint | `{f['affected_endpoint']}` |")
        lines.append(f"| Detected by | {', '.join(f['detected_by'])} |")
        lines.append(f"| Confidence | {f['confidence']} |")
        lines.append(f"")
        lines.append(f"**Reproduction:**\n```\n{f['reproduction']}\n```\n")
        lines.append(f"**Impact:**\n{f['impact']}\n")
        if f["evidence"]:
            lines.append(f"**Evidence:**\n```\n{f['evidence'][:500]}\n```\n")
        lines.append(f"---\n")

    path.write_text("\n".join(lines))


# ─── UTILITIES ────────────────────────────────────────────────────────────────

def _read_lines(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {l.strip().lower() for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")}


def _phase_delay(cfg: Config):
    if cfg.phase_delay > 0:
        print(f"\n  [..] Cooling down {cfg.phase_delay}s...")
        time.sleep(cfg.phase_delay)


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Vulnerability Assessment Orchestrator — Kali tools, disclosure-ready output",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-f", "--file", required=True, help="File with initial subdomains")
    parser.add_argument("-d", "--domain", required=True, help="Base domain")
    parser.add_argument("-o", "--output", default="./report", help="Output directory")
    parser.add_argument(
        "--phase", default="all",
        help="Comma-separated: passive,dns,nmap,http,discover,vuln,correlate"
    )
    parser.add_argument("--nmap-timing", default="-T3", choices=["-T1", "-T2", "-T3", "-T4"])
    parser.add_argument("--nmap-ports", default=None)
    parser.add_argument("--httpx-rl", type=int, default=10)
    parser.add_argument("--nuclei-rl", type=int, default=10)
    parser.add_argument("--nuclei-threads", type=int, default=10)
    parser.add_argument("--sqlmap-rate", default="10")
    parser.add_argument("--phase-delay", type=int, default=15)
    parser.add_argument("--no-testssl", action="store_true")
    parser.add_argument("--no-wpscan", action="store_true")
    parser.add_argument("--no-sqlmap", action="store_true")
    parser.add_argument("--no-subjack", action="store_true")
    args = parser.parse_args()

    cfg = Config(
        domain=args.domain.lower(),
        subs_file=args.file,
        output_dir=args.output,
        nmap_timing=args.nmap_timing,
        httpx_rate_limit=args.httpx_rl,
        nuclei_rate_limit=args.nuclei_rl,
        nuclei_threads=args.nuclei_threads,
        sqlmap_rate=args.sqlmap_rate,
        phase_delay=args.phase_delay,
        run_testssl=not args.no_testssl,
        run_wpscan=not args.no_wpscan,
        run_sqlmap=not args.no_sqlmap,
        run_subjack=not args.no_subjack,
    )
    if args.nmap_ports:
        cfg.nmap_ports = args.nmap_ports

    all_phases = ["passive", "dns", "nmap", "http", "discover", "vuln", "correlate"]
    phases = all_phases if args.phase == "all" else [p.strip() for p in args.phase.split(",")]

    out_dir = Path(cfg.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    runner = ToolRunner(cfg)

    print(f"[*] TARGET: {cfg.domain}")
    print(f"[*] PHASES: {', '.join(phases)}")
    print(f"[*] OUTPUT: {out_dir.resolve()}")
    print(f"[*] MODE: Vulnerability Assessment (responsible disclosure)")

    subs: set[str] = set()
    http_results: dict = {}
    discovered: dict = {"params": {}, "paths": {}}
    findings: list[dict] = []

    if "passive" in phases:
        subs = phase_passive(cfg, runner, out_dir)
        _phase_delay(cfg)

    if "passive" not in phases:
        subs = _read_lines(Path(cfg.subs_file))
        merged = out_dir / "all_subdomains.txt"
        if merged.exists():
            subs.update(_read_lines(merged))

    if "dns" in phases:
        subs = phase_dns(cfg, runner, out_dir, subs)
        _phase_delay(cfg)

    if "nmap" in phases:
        phase_nmap(cfg, runner, out_dir, subs)
        _phase_delay(cfg)

    if "http" in phases:
        http_results = phase_http(cfg, runner, out_dir, subs)
        _phase_delay(cfg)

    if "discover" in phases:
        live_file = out_dir / "live_hosts.txt"
        live_hosts = _read_lines(live_file) if live_file.exists() else set(subs)
        discovered = phase_discover(cfg, runner, out_dir, live_hosts)
        _phase_delay(cfg)

    if "vuln" in phases:
        live_file = out_dir / "live_hosts.txt"
        live_hosts = _read_lines(live_file) if live_file.exists() else set(subs)
        # Load discovered surface if not run in this session
        disc_file = out_dir / "discovered_surface.json"
        if disc_file.exists():
            discovered = json.loads(disc_file.read_text())
        findings = phase_vuln(cfg, runner, out_dir, subs, http_results, discovered)
        _phase_delay(cfg)

    if "correlate" in phases:
        # Load findings from disk if vuln phase not run in this session
        if not findings:
            vuln_dir = out_dir / "vuln"
            if vuln_dir.exists():
                for jf in vuln_dir.glob("*.jsonl"):
                    for line in jf.read_text().splitlines():
                        try:
                            entry = json.loads(line.strip())
                            findings.append({
                                "source": "nuclei",
                                "template_id": entry.get("template-id", ""),
                                "title": entry.get("info", {}).get("name", ""),
                                "severity": entry.get("info", {}).get("severity", "unknown"),
                                "cvss": entry.get("info", {}).get("cvss", {}).get("score", ""),
                                "cve": "",
                                "host": entry.get("host", ""),
                                "matched_at": entry.get("matched-at", ""),
                                "evidence": entry.get("matcher-name", ""),
                                "raw": entry,
                            })
                        except json.JSONDecodeError:
                            continue
        phase_correlate(cfg, runner, out_dir, findings)

    # Final summary
    print(f"\n{'=' * 60}")
    print(f"  ASSESSMENT COMPLETE")
    print(f"  Report: {out_dir / 'disclosure_report.md'}")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()   