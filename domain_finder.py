#!/usr/bin/env python3
"""
domain_finder.py — Company Domain & Subsidiary Discovery Tool
==============================================================
Aggregates domain and corporate intelligence from multiple sources:

  DOMAIN DISCOVERY
  ─────────────────
  1. Certificate Transparency logs  (crt.sh)
  2. DNS record analysis            (A, MX, TXT/SPF, NS, CNAME)
  3. Reverse WHOIS pivot            (ViewDNS.info public API)
  4. Wayback Machine CDX API        (archived URLs → extra (sub)domains)
  5. SPF record chain walking       (follow include: directives)
  6. Built-in subdomain wordlist    (common names brute-force)
  7. External tool integration      (subfinder / amass / assetfinder)
  8. Live HTTP probing              (validate which hosts respond)

  SUBSIDIARY / ACQUISITION DISCOVERY
  ────────────────────────────────────
  9.  Wikipedia infobox scraping    (Subsidiaries / Divisions sections)
  10. OpenCorporates free API       (corporate family tree)
  11. DuckDuckGo news headlines     (acquisition news search)

Usage:
  python3 domain_finder.py -d example.com [options]
  python3 domain_finder.py -d example.com -c "Acme Corp" --subsidiaries

Options:
  -d, --domain        Seed domain (required)
  -c, --company       Company / organisation name (required for subsidiary discovery)
  -o, --output        Write results to this file (default: results.txt)
  --subsidiaries      Enable subsidiary / acquisition discovery
  --no-probe          Skip HTTP probing of discovered hosts
  --no-brute          Skip built-in subdomain brute-force
  --no-external       Skip external tools (subfinder/amass/assetfinder)
  --threads           Concurrent threads for HTTP probing  (default: 50)
  --timeout           HTTP probe timeout in seconds        (default: 5)
  --verify-ssl        Enforce strict SSL certificate validation
  -v, --verbose       Show debug / info messages

Requirements (pip install):
  requests  dnspython  rich  beautifulsoup4

Optional system tools (improve coverage):
  subfinder    https://github.com/projectdiscovery/subfinder
  amass        https://github.com/owasp-amass/amass
  assetfinder  https://github.com/tomnomnom/assetfinder
"""

import argparse
import concurrent.futures
import json
import logging
import re
import socket
import subprocess
import sys
import time
from collections import defaultdict
from urllib.parse import urlparse, quote

# ---------------------------------------------------------------------------
# Optional dependency checks (must be before rich import)
# ---------------------------------------------------------------------------
def _require(package: str, install: str) -> None:
    try:
        __import__(package)
    except ImportError:
        sys.exit(f"[!] Missing dependency: pip install {install}")

_require("requests",  "requests")
_require("dns",       "dnspython")
_require("rich",      "rich")
_require("bs4",       "beautifulsoup4")

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import dns.resolver
import dns.reversename
from bs4 import BeautifulSoup

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    Progress, SpinnerColumn, TextColumn, BarColumn,
    TaskProgressColumn, TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text
from rich.columns import Columns
from rich.rule import Rule
from rich.padding import Padding
import urllib3

# SSL warnings are suppressed at probe time when verify_ssl=False; see probe_host().

# ---------------------------------------------------------------------------
# Console & Logging
# ---------------------------------------------------------------------------
console = Console(highlight=False)

logging.basicConfig(
    format="%(levelname)s %(message)s",
    level=logging.WARNING,
)
log = logging.getLogger("domain_finder")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DEFAULT_THREADS        = 50
DEFAULT_TIMEOUT        = 5
TOOL_VERSION           = "1.0.0"
SPF_MAX_DEPTH          = 5
EXTERNAL_TOOL_TIMEOUT  = 120

COMMON_SUBDOMAINS = [
    "www", "mail", "smtp", "imap", "pop", "pop3", "webmail", "email",
    "mx", "mx1", "mx2", "ns", "ns1", "ns2", "dns", "dns1", "dns2",
    "ftp", "sftp", "ssh", "vpn", "remote", "citrix", "rdp",
    "dev", "stage", "staging", "test", "uat", "qa", "sandbox",
    "prod", "production", "api", "api2", "api-v2", "v2", "v3",
    "app", "apps", "web", "web2", "portal", "secure", "ssl",
    "admin", "panel", "dashboard", "control", "cp", "cpanel",
    "confluence", "jira", "gitlab", "github", "git", "bitbucket",
    "jenkins", "ci", "cd", "build", "deploy",
    "shop", "store", "ecom", "cart", "checkout", "pay", "payment",
    "cdn", "static", "assets", "media", "img", "images", "video",
    "upload", "download", "files", "storage", "backup",
    "blog", "news", "press", "events", "help", "support", "docs",
    "kb", "forum", "community", "status", "monitor", "health",
    "internal", "intranet", "extranet", "corp", "office",
    "careers", "jobs", "hr", "finance", "legal",
    "login", "auth", "sso", "oauth", "id", "account", "accounts",
    "autodiscover", "autoconfig", "exchange", "owa",
    "mobile", "m", "wap", "ios", "android",
    "chat", "meet", "video", "conference", "webinar",
    "analytics", "tracking", "metrics", "stats", "data",
    "aws", "azure", "gcp", "cloud", "k8s", "docker",
]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; DomainFinder/2.0; "
        "+https://github.com/elementalsouls/Find_Subsidiaries)"
    )
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

BANNER = r"""
  ____                        _         _____ _           _
 |  _ \  ___  _ __ ___   __ _(_)_ __   |  ___(_)_ __   __| | ___ _ __
 | | | |/ _ \| '_ ` _ \ / _` | | '_ \  | |_  | | '_ \ / _` |/ _ \ '__|
 | |_| | (_) | | | | | | (_| | | | | | |  _| | | | | | (_| |  __/ |
 |____/ \___/|_| |_| |_|\__,_|_|_| |_| |_|   |_|_| |_|\__,_|\___|_|
"""


def print_banner() -> None:
    console.print(
        Panel(
            Text(BANNER, style="bold cyan", justify="center"),
            subtitle=f"[dim]Company Domain & Subsidiary Discovery Tool  v{TOOL_VERSION}[/dim]",
            border_style="cyan",
            expand=True,
        )
    )
    console.print()


# ---------------------------------------------------------------------------
# HTTP session factory (with retries)
# ---------------------------------------------------------------------------

def make_session(timeout: int = DEFAULT_TIMEOUT) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update(HEADERS)
    return session


# ---------------------------------------------------------------------------
# 1. Certificate Transparency — crt.sh
# ---------------------------------------------------------------------------

def query_crtsh(domain: str, session: requests.Session) -> set:
    """Return all (sub)domains found in crt.sh CT logs for the seed domain."""
    log.info("[crt.sh] Querying certificate transparency logs …")
    found = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        resp = session.get(url, timeout=30)
        if resp.status_code == 200:
            for entry in resp.json():
                for name in entry.get("name_value", "").splitlines():
                    name = name.strip().lstrip("*.")
                    if name and domain in name:
                        found.add(name.lower())
    except Exception as exc:
        log.warning("[crt.sh] Error: %s", exc)
    log.info("[crt.sh] Found %d entries", len(found))
    return found


# ---------------------------------------------------------------------------
# 2. DNS Record Analysis
# ---------------------------------------------------------------------------

def query_dns(domain: str) -> dict:
    """Resolve A, MX, TXT (SPF), NS, CNAME, AAAA records for a domain."""
    record_types = ["A", "MX", "TXT", "NS", "CNAME", "AAAA"]
    results = defaultdict(list)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                results[rtype].append(str(rdata).rstrip("."))
        except Exception:
            pass
    return dict(results)


def extract_spf_domains(spf_record: str) -> set:
    """Parse an SPF TXT record and extract all referenced domains."""
    found = set()
    patterns = [
        r"include:([a-zA-Z0-9._-]+)",
        r"redirect=([a-zA-Z0-9._-]+)",
        r"\ba:([a-zA-Z0-9._-]+)",
        r"\bmx:([a-zA-Z0-9._-]+)",
    ]
    for pat in patterns:
        for match in re.findall(pat, spf_record, re.IGNORECASE):
            found.add(match.lower().rstrip("."))
    return found


def walk_spf(domain: str, visited: set | None = None, depth: int = 0) -> set:
    """Recursively follow SPF include: chains and collect all referenced domains."""
    if visited is None:
        visited = set()
    if domain in visited or depth > SPF_MAX_DEPTH:
        return set()
    visited.add(domain)
    found = set()
    try:
        records = query_dns(domain).get("TXT", [])
        for txt in records:
            if "v=spf1" in txt.lower():
                refs = extract_spf_domains(txt)
                found.update(refs)
                for ref in refs:
                    found.update(walk_spf(ref, visited, depth + 1))
    except Exception as exc:
        log.warning("[SPF] Error walking %s: %s", domain, exc)
    return found


def dns_pivot(domain: str) -> dict:
    """Full DNS analysis: records + derived domain hints from MX / NS / SPF."""
    log.info("[DNS] Analysing %s", domain)
    records = query_dns(domain)
    related = set()

    for mx in records.get("MX", []):
        mx_host = re.sub(r"^\d+\s+", "", mx).rstrip(".")
        related.add(mx_host.lower())
        parts = mx_host.split(".")
        if len(parts) >= 2:
            related.add(".".join(parts[-2:]).lower())

    for ns in records.get("NS", []):
        related.add(ns.rstrip(".").lower())

    related.update(walk_spf(domain))
    return {"records": records, "related_domains": related}


# ---------------------------------------------------------------------------
# 3. Reverse WHOIS via ViewDNS.info
# ---------------------------------------------------------------------------

def reverse_whois(company_name: str, session: requests.Session) -> set:
    """Query ViewDNS.info reverse WHOIS for domains registered by the same org."""
    if not company_name:
        return set()
    log.info("[WHOIS] Reverse WHOIS for '%s' …", company_name)
    found = set()
    url = (
        f"https://viewdns.info/reversewhois/"
        f"?q={quote(company_name)}&output=json"
    )
    try:
        resp = session.get(url, timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            for entry in data.get("response", {}).get("domains", []):
                d = entry.get("domain", "").strip().lower()
                if d:
                    found.add(d)
    except Exception as exc:
        log.warning("[WHOIS] Error: %s", exc)
    log.info("[WHOIS] Found %d domains", len(found))
    return found


# ---------------------------------------------------------------------------
# 4. Wayback Machine CDX API
# ---------------------------------------------------------------------------

def wayback_domains(domain: str, session: requests.Session) -> set:
    """Query the Wayback CDX API and extract unique (sub)domain names."""
    log.info("[Wayback] Querying archive.org CDX for %s …", domain)
    found = set()
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=5000"
    )
    try:
        resp = session.get(url, timeout=60)
        if resp.status_code == 200:
            for row in resp.json():
                if not row:
                    continue
                raw = row[0] if isinstance(row, list) else row
                try:
                    host = urlparse(raw).hostname or ""
                    if host and domain in host:
                        found.add(host.lower().lstrip("*."))
                except Exception:
                    pass
    except Exception as exc:
        log.warning("[Wayback] Error: %s", exc)
    log.info("[Wayback] Found %d (sub)domains", len(found))
    return found


# ---------------------------------------------------------------------------
# 5. External tool integration (subfinder / amass / assetfinder)
# ---------------------------------------------------------------------------

def run_external_tool(tool: str, domain: str) -> set:
    """Run an external subdomain enumeration tool and return results."""
    found = set()
    commands = {
        "subfinder":    ["subfinder", "-d", domain, "-silent", "-all"],
        "amass":        ["amass", "enum", "-passive", "-d", domain],
        "assetfinder":  ["assetfinder", "--subs-only", domain],
    }
    cmd = commands.get(tool)
    if not cmd:
        return found
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=EXTERNAL_TOOL_TIMEOUT)
        for line in proc.stdout.splitlines():
            line = line.strip().lower()
            if line and domain in line:
                found.add(line)
        log.info("[%s] Found %d subdomains", tool, len(found))
    except FileNotFoundError:
        log.debug("[%s] Not installed, skipping", tool)
    except subprocess.TimeoutExpired:
        log.warning("[%s] Timed out", tool)
    except Exception as exc:
        log.warning("[%s] Error: %s", tool, exc)
    return found


def run_all_external_tools(domain: str) -> set:
    found = set()
    for tool in ("subfinder", "amass", "assetfinder"):
        found.update(run_external_tool(tool, domain))
    return found


# ---------------------------------------------------------------------------
# 6. Built-in subdomain brute-force
# ---------------------------------------------------------------------------

def brute_force_subdomains(domain: str, wordlist: list | None = None) -> set:
    """Resolve common subdomain names; return only those that resolve."""
    if wordlist is None:
        wordlist = COMMON_SUBDOMAINS
    log.info("[Brute] Testing %d common subdomain names …", len(wordlist))
    found = set()
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3

    def resolve_sub(sub: str) -> str | None:
        fqdn = f"{sub}.{domain}"
        for rtype in ("A", "CNAME"):
            try:
                resolver.resolve(fqdn, rtype)
                return fqdn
            except Exception:
                pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        futures = {pool.submit(resolve_sub, sub): sub for sub in wordlist}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.add(result.lower())

    log.info("[Brute] %d subdomains resolved", len(found))
    return found


# ---------------------------------------------------------------------------
# 7. Live HTTP probing
# ---------------------------------------------------------------------------

def _extract_title(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    tag = soup.find("title")
    if tag:
        title = re.sub(r"\s+", " ", tag.get_text()).strip()
        return title[:120]
    return ""


def probe_host(host: str, timeout: int, verify_ssl: bool = False) -> dict | None:
    """
    Probe a hostname over HTTPS then HTTP.
    Returns a result dict or None if unreachable.

    ``verify_ssl=False`` (default) allows probing hosts with self-signed or
    expired certificates.  Pass ``verify_ssl=True`` for strict validation.
    """
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            # Suppress InsecureRequestWarning only when SSL verification is
            # intentionally disabled (self-signed / expired cert scanning).
            ctx = urllib3.warnings.catch_warnings() if not verify_ssl else None
            if ctx:
                import warnings
                ctx.__enter__()
                warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
            try:
                resp = requests.get(
                    url,
                    timeout=timeout,
                    allow_redirects=True,
                    headers=HEADERS,
                    verify=verify_ssl,
                )
            finally:
                if ctx:
                    ctx.__exit__(None, None, None)
            return {
                "host":     host,
                "url":      url,
                "status":   resp.status_code,
                "redirect": resp.url if resp.url != url else None,
                "server":   resp.headers.get("Server", ""),
                "title":    _extract_title(resp.text),
            }
        except Exception:
            continue
    return None


def probe_all_hosts(
    hosts: set,
    threads: int = DEFAULT_THREADS,
    timeout: int = DEFAULT_TIMEOUT,
    verify_ssl: bool = False,
) -> list:
    """Probe all hosts concurrently; return list of live-host dicts."""
    live = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(probe_host, h, timeout, verify_ssl): h for h in hosts}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                live.append(result)
    return sorted(live, key=lambda x: x["host"])


# ---------------------------------------------------------------------------
# 8. Subsidiary / Acquisition Discovery
# ---------------------------------------------------------------------------

def _wikipedia_slug(company_name: str) -> str:
    """Convert a company name to a Wikipedia article slug."""
    return company_name.strip().replace(" ", "_")


def scrape_wikipedia_subsidiaries(company_name: str, session: requests.Session) -> list:
    """
    Scrape the Wikipedia page for *company_name* and return a list of
    subsidiary / division names found in the infobox or 'Subsidiaries' section.

    Wikipedia infoboxes typically have a row labelled 'Subsidiaries' or
    'Divisions'.  We also look for a dedicated ==Subsidiaries== section.
    """
    if not company_name:
        return []

    slug = _wikipedia_slug(company_name)
    url  = f"https://en.wikipedia.org/wiki/{quote(slug)}"
    log.info("[Wikipedia] Fetching %s", url)

    subs = []
    try:
        resp = session.get(url, timeout=20)
        if resp.status_code != 200:
            log.warning("[Wikipedia] HTTP %d for %s", resp.status_code, url)
            return []

        soup = BeautifulSoup(resp.text, "html.parser")

        # ── Infobox rows ────────────────────────────────────────────────────
        infobox = soup.find("table", class_=re.compile(r"infobox"))
        if infobox:
            for row in infobox.find_all("tr"):
                header = row.find("th")
                if header and re.search(r"subsidiar|division|owned|affiliate",
                                        header.get_text(), re.I):
                    td = row.find("td")
                    if td:
                        for item in td.find_all(["li", "a"]):
                            name = item.get_text(strip=True)
                            if name and len(name) > 2:
                                subs.append(name)

        # ── Dedicated ==Subsidiaries== heading in article body ───────────────
        for heading in soup.find_all(["h2", "h3"]):
            if re.search(r"subsidiar|acquisition|division", heading.get_text(), re.I):
                sibling = heading.find_next_sibling()
                while sibling and sibling.name not in ("h2", "h3"):
                    for item in sibling.find_all(["li", "a"]):
                        name = item.get_text(strip=True)
                        if name and len(name) > 2:
                            subs.append(name)
                    sibling = sibling.find_next_sibling()

    except Exception as exc:
        log.warning("[Wikipedia] Error: %s", exc)

    # Deduplicate while preserving order
    seen  = set()
    clean = []
    for s in subs:
        s = s.strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            clean.append(s)

    log.info("[Wikipedia] Found %d subsidiaries", len(clean))
    return clean


def opencorporates_subsidiaries(company_name: str, session: requests.Session) -> list:
    """
    Query the OpenCorporates free search API for companies whose name
    matches *company_name*.  Returns a list of dicts with name, jurisdiction,
    company_number, and opencorporates_url.

    Note: This uses the public /companies/search endpoint which requires no
    API key for basic usage.
    """
    if not company_name:
        return []

    log.info("[OpenCorporates] Searching for '%s' …", company_name)
    results = []
    url = (
        "https://api.opencorporates.com/v0.4/companies/search"
        f"?q={quote(company_name)}&inactive=false&per_page=30"
    )
    try:
        resp = session.get(url, timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            companies = (
                data.get("results", {})
                    .get("companies", [])
            )
            for entry in companies:
                c = entry.get("company", {})
                results.append({
                    "name":        c.get("name", ""),
                    "jurisdiction": c.get("jurisdiction_code", ""),
                    "number":      c.get("company_number", ""),
                    "url":         c.get("opencorporates_url", ""),
                    "status":      c.get("current_status", ""),
                })
    except Exception as exc:
        log.warning("[OpenCorporates] Error: %s", exc)

    log.info("[OpenCorporates] Found %d companies", len(results))
    return results


def duckduckgo_acquisition_news(company_name: str, session: requests.Session) -> list:
    """
    Search DuckDuckGo (HTML) for recent acquisition news about *company_name*.
    Returns a list of dicts: title, url, snippet.

    DuckDuckGo does not require an API key and does not block simple GET requests.
    """
    if not company_name:
        return []

    log.info("[DDG News] Searching acquisition news for '%s' …", company_name)
    query   = f"{company_name} acquisition OR acquired OR subsidiary OR merger"
    url     = f"https://duckduckgo.com/html/?q={quote(query)}"
    results = []
    try:
        resp = session.get(url, timeout=20)
        if resp.status_code != 200:
            return []

        soup = BeautifulSoup(resp.text, "html.parser")
        for result in soup.select(".result")[:15]:
            title_tag   = result.select_one(".result__title a")
            snippet_tag = result.select_one(".result__snippet")
            if not title_tag:
                continue
            title   = title_tag.get_text(strip=True)
            href    = title_tag.get("href", "")
            snippet = snippet_tag.get_text(strip=True) if snippet_tag else ""
            if title:
                results.append({"title": title, "url": href, "snippet": snippet})
    except Exception as exc:
        log.warning("[DDG News] Error: %s", exc)

    log.info("[DDG News] Found %d news results", len(results))
    return results


# ---------------------------------------------------------------------------
# Rich output helpers
# ---------------------------------------------------------------------------

def _section(title: str, emoji: str = "►") -> None:
    console.print()
    console.print(Rule(f"[bold cyan]{emoji}  {title}[/bold cyan]", style="cyan"))


def _status(msg: str) -> None:
    console.print(f"  [dim]↳[/dim] {msg}")


def render_dns_table(domain: str, records: dict) -> None:
    table = Table(
        title=f"DNS Records — {domain}",
        box=box.ROUNDED,
        border_style="blue",
        show_header=True,
        header_style="bold blue",
        min_width=70,
    )
    table.add_column("Type",  style="bold yellow", width=8)
    table.add_column("Value", style="white")

    for rtype in ("A", "AAAA", "MX", "NS", "CNAME", "TXT"):
        for val in records.get(rtype, []):
            display = val if len(val) <= 90 else val[:87] + "…"
            table.add_row(rtype, display)

    if table.row_count:
        console.print(Padding(table, (0, 2)))
    else:
        console.print("  [dim]No DNS records found.[/dim]")


def render_domains_table(title: str, domains: set | list, highlight: str = "") -> None:
    if not domains:
        console.print(f"  [dim]No results.[/dim]")
        return

    table = Table(
        title=title,
        box=box.SIMPLE_HEAD,
        border_style="green",
        show_header=True,
        header_style="bold green",
        min_width=60,
    )
    table.add_column("#",      style="dim",        width=5,  justify="right")
    table.add_column("Domain / Host", style="bright_white")

    for i, d in enumerate(sorted(domains), 1):
        style = "bold cyan" if highlight and highlight in d else "white"
        table.add_row(str(i), Text(d, style=style))

    console.print(Padding(table, (0, 2)))


def render_live_hosts_table(live_hosts: list) -> None:
    if not live_hosts:
        console.print("  [dim]No live hosts found.[/dim]")
        return

    table = Table(
        title="Live HTTP Hosts",
        box=box.ROUNDED,
        border_style="magenta",
        show_header=True,
        header_style="bold magenta",
        min_width=80,
    )
    table.add_column("Host",    style="bold cyan",   min_width=30)
    table.add_column("Status",  style="yellow",      width=8,  justify="center")
    table.add_column("Server",  style="dim",         width=20)
    table.add_column("Title",   style="white",       min_width=30)

    for h in live_hosts:
        status = h["status"]
        status_style = (
            "bold green"  if status < 300 else
            "bold yellow" if status < 400 else
            "bold red"
        )
        table.add_row(
            h["host"],
            Text(str(status), style=status_style),
            h.get("server", "") or "—",
            h.get("title",  "") or "—",
        )

    console.print(Padding(table, (0, 2)))


def render_subsidiaries_table(subs: list, title: str) -> None:
    if not subs:
        console.print("  [dim]No subsidiaries found from this source.[/dim]")
        return

    table = Table(
        title=title,
        box=box.SIMPLE_HEAD,
        border_style="yellow",
        show_header=True,
        header_style="bold yellow",
        min_width=60,
    )
    table.add_column("#",    style="dim", width=5, justify="right")
    table.add_column("Name", style="bold white")

    for i, s in enumerate(subs, 1):
        table.add_row(str(i), s if isinstance(s, str) else s.get("name", ""))

    console.print(Padding(table, (0, 2)))


def render_opencorporates_table(companies: list) -> None:
    if not companies:
        console.print("  [dim]No OpenCorporates results.[/dim]")
        return

    table = Table(
        title="OpenCorporates — Corporate Matches",
        box=box.ROUNDED,
        border_style="yellow",
        show_header=True,
        header_style="bold yellow",
        min_width=80,
    )
    table.add_column("Name",         style="bold white",  min_width=30)
    table.add_column("Jurisdiction", style="cyan",        width=14)
    table.add_column("Status",       style="dim",         width=14)
    table.add_column("Number",       style="dim",         width=16)

    for c in companies[:25]:
        table.add_row(
            c.get("name", ""),
            c.get("jurisdiction", ""),
            c.get("status", "") or "—",
            c.get("number", ""),
        )

    console.print(Padding(table, (0, 2)))


def render_news_table(news: list) -> None:
    if not news:
        console.print("  [dim]No news results found.[/dim]")
        return

    table = Table(
        title="Acquisition News (DuckDuckGo)",
        box=box.SIMPLE_HEAD,
        border_style="red",
        show_header=True,
        header_style="bold red",
        min_width=80,
    )
    table.add_column("#",       style="dim",        width=4,  justify="right")
    table.add_column("Headline", style="bold white", min_width=50)
    table.add_column("Snippet",  style="dim",        min_width=30)

    for i, item in enumerate(news, 1):
        table.add_row(
            str(i),
            item.get("title", ""),
            item.get("snippet", "")[:80] or "—",
        )

    console.print(Padding(table, (0, 2)))


# ---------------------------------------------------------------------------
# Summary panel
# ---------------------------------------------------------------------------

def render_summary(
    domain:       str,
    company:      str,
    all_domains:  set,
    live_hosts:   list,
    subs_wiki:    list,
    subs_oc:      list,
) -> None:
    console.print()
    console.print(Rule("[bold white]SCAN SUMMARY[/bold white]", style="white"))

    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(justify="left")
    grid.add_column(justify="left")
    grid.add_column(justify="left")

    def stat(label: str, value: int, color: str = "cyan") -> tuple:
        return (
            Text(label + ":", style="dim"),
            Text(str(value), style=f"bold {color}"),
        )

    pairs = [
        stat("Seed domain",         1,               "white"),
        stat("Unique domains found", len(all_domains), "cyan"),
        stat("Live HTTP hosts",      len(live_hosts),  "green"),
        stat("Wikipedia subsidiaries", len(subs_wiki), "yellow"),
        stat("OpenCorporates matches", len(subs_oc),   "yellow"),
    ]
    for label, value in pairs:
        grid.add_row(label, value, "")

    console.print(
        Panel(
            grid,
            title=f"[bold cyan]Target: {domain}[/bold cyan]"
                  + (f"  |  Company: [bold yellow]{company}[/bold yellow]" if company else ""),
            border_style="cyan",
            expand=False,
        )
    )
    console.print()


# ---------------------------------------------------------------------------
# File output
# ---------------------------------------------------------------------------

def write_results(
    path:         str,
    domain:       str,
    company:      str,
    all_domains:  set,
    live_hosts:   list,
    subs_wiki:    list,
    subs_oc:      list,
    news:         list,
) -> None:
    lines = [
        "=" * 70,
        f"DomainFinder v{TOOL_VERSION} — Results",
        f"Seed domain : {domain}",
        f"Company     : {company or '—'}",
        "=" * 70,
        "",
        f"[ ALL DISCOVERED DOMAINS ({len(all_domains)}) ]",
    ]
    lines += sorted(all_domains)
    lines += ["", f"[ LIVE HTTP HOSTS ({len(live_hosts)}) ]"]
    for h in live_hosts:
        redir = f" → {h['redirect']}" if h.get("redirect") else ""
        lines.append(f"  {h['status']}  {h['host']}{redir}  [{h.get('title', '')}]")

    if subs_wiki:
        lines += ["", f"[ WIKIPEDIA SUBSIDIARIES ({len(subs_wiki)}) ]"]
        lines += [f"  {s}" for s in subs_wiki]

    if subs_oc:
        lines += ["", f"[ OPENCORPORATES MATCHES ({len(subs_oc)}) ]"]
        for c in subs_oc:
            lines.append(f"  {c['name']}  [{c['jurisdiction']}]  {c['number']}")

    if news:
        lines += ["", f"[ ACQUISITION NEWS ({len(news)}) ]"]
        for item in news:
            lines.append(f"  {item['title']}")
            if item.get("snippet"):
                lines.append(f"    {item['snippet']}")

    lines += ["", "=" * 70]

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    console.print(f"\n  [bold green]✔[/bold green]  Results saved → [cyan]{path}[/cyan]")


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Company Domain & Subsidiary Discovery Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 domain_finder.py -d example.com\n"
            "  python3 domain_finder.py -d example.com -c 'Acme Corp' --subsidiaries\n"
            "  python3 domain_finder.py -d example.com --no-probe --no-brute -v\n"
        ),
    )
    parser.add_argument("-d", "--domain",      required=True, help="Seed domain (required)")
    parser.add_argument("-c", "--company",     default="",    help="Company name for WHOIS / subsidiary pivot")
    parser.add_argument("-o", "--output",      default="results.txt", help="Output file (default: results.txt)")
    parser.add_argument("--subsidiaries",      action="store_true",   help="Enable subsidiary / acquisition discovery")
    parser.add_argument("--no-probe",          action="store_true",   help="Skip HTTP probing")
    parser.add_argument("--no-brute",          action="store_true",   help="Skip subdomain brute-force")
    parser.add_argument("--no-external",       action="store_true",   help="Skip external tools")
    parser.add_argument("--threads",           type=int, default=DEFAULT_THREADS, metavar="N", help=f"Probe threads (default: {DEFAULT_THREADS})")
    parser.add_argument("--timeout",           type=int, default=DEFAULT_TIMEOUT, metavar="S", help=f"Probe timeout seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--verify-ssl",        action="store_true",   help="Enforce SSL cert validation during probing")
    parser.add_argument("-v", "--verbose",     action="store_true",   help="Show debug / info messages")
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main orchestration
# ---------------------------------------------------------------------------

def main() -> None:
    args   = parse_args()
    domain  = args.domain.strip().lower().lstrip("*.")

    if args.verbose:
        log.setLevel(logging.DEBUG)
    else:
        log.setLevel(logging.WARNING)

    print_banner()

    session = make_session(timeout=args.timeout)

    all_domains: set  = {domain}
    dns_records: dict = {}

    # ── Progress tracker ────────────────────────────────────────────────────
    progress = Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=30),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )

    # ====================================================================
    # DOMAIN DISCOVERY
    # ====================================================================
    _section("DOMAIN DISCOVERY", "🔍")

    with progress:
        # 1. crt.sh
        t = progress.add_task("Certificate Transparency  (crt.sh)", total=None)
        ct_domains = query_crtsh(domain, session)
        all_domains.update(ct_domains)
        progress.update(t, completed=1, total=1)
        _status(f"crt.sh → [bold]{len(ct_domains)}[/bold] entries")

        # 2. DNS
        t = progress.add_task("DNS record analysis", total=None)
        dns_result  = dns_pivot(domain)
        dns_records = dns_result["records"]
        related     = dns_result["related_domains"]
        all_domains.update(related)
        progress.update(t, completed=1, total=1)
        _status(f"DNS → [bold]{len(related)}[/bold] related domains")

        # 3. Reverse WHOIS
        t = progress.add_task("Reverse WHOIS  (ViewDNS.info)", total=None)
        whois_domains = reverse_whois(args.company, session)
        all_domains.update(whois_domains)
        progress.update(t, completed=1, total=1)
        _status(f"WHOIS → [bold]{len(whois_domains)}[/bold] domains")

        # 4. Wayback Machine
        t = progress.add_task("Wayback Machine CDX API", total=None)
        wb_domains = wayback_domains(domain, session)
        all_domains.update(wb_domains)
        progress.update(t, completed=1, total=1)
        _status(f"Wayback → [bold]{len(wb_domains)}[/bold] (sub)domains")

        # 5. External tools
        if not args.no_external:
            t = progress.add_task("External tools  (subfinder / amass / assetfinder)", total=None)
            ext_domains = run_all_external_tools(domain)
            all_domains.update(ext_domains)
            progress.update(t, completed=1, total=1)
            _status(f"External tools → [bold]{len(ext_domains)}[/bold] subdomains")

        # 6. Brute-force
        if not args.no_brute:
            t = progress.add_task(f"Subdomain brute-force  ({len(COMMON_SUBDOMAINS)} names)", total=None)
            brute_domains = brute_force_subdomains(domain)
            all_domains.update(brute_domains)
            progress.update(t, completed=1, total=1)
            _status(f"Brute-force → [bold]{len(brute_domains)}[/bold] resolved")

    # ── DNS records table ────────────────────────────────────────────────
    _section("DNS RECORDS", "📡")
    render_dns_table(domain, dns_records)

    # ── All discovered domains table ─────────────────────────────────────
    _section(f"ALL DISCOVERED DOMAINS  ({len(all_domains)})", "🌐")
    render_domains_table(f"Domains related to {domain}", all_domains, highlight=domain)

    # ── HTTP probing ─────────────────────────────────────────────────────
    live_hosts: list = []
    if not args.no_probe:
        _section("LIVE HTTP PROBING", "🔌")
        console.print(
            f"  Probing [bold]{len(all_domains)}[/bold] hosts with "
            f"[bold]{args.threads}[/bold] threads …"
        )
        with progress:
            t = progress.add_task("HTTP probing", total=len(all_domains))
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
                futures = {
                    pool.submit(probe_host, h, args.timeout, args.verify_ssl): h
                    for h in all_domains
                }
                for future in concurrent.futures.as_completed(futures):
                    result = future.result()
                    if result:
                        live_hosts.append(result)
                    progress.advance(t)

        live_hosts.sort(key=lambda x: x["host"])
        _status(f"[bold green]{len(live_hosts)}[/bold green] live hosts found")
        render_live_hosts_table(live_hosts)

    # ====================================================================
    # SUBSIDIARY / ACQUISITION DISCOVERY
    # ====================================================================
    subs_wiki: list  = []
    subs_oc:   list  = []
    news:      list  = []

    if args.subsidiaries:
        if not args.company:
            console.print(
                "\n  [bold yellow]⚠[/bold yellow]  "
                "Pass [cyan]-c / --company[/cyan] to enable subsidiary discovery.\n"
            )
        else:
            _section("SUBSIDIARY & ACQUISITION DISCOVERY", "🏢")
            with progress:
                # Wikipedia
                t = progress.add_task("Wikipedia infobox scraping", total=None)
                subs_wiki = scrape_wikipedia_subsidiaries(args.company, session)
                progress.update(t, completed=1, total=1)
                _status(f"Wikipedia → [bold]{len(subs_wiki)}[/bold] subsidiaries / divisions")

                # OpenCorporates
                t = progress.add_task("OpenCorporates API search", total=None)
                subs_oc = opencorporates_subsidiaries(args.company, session)
                progress.update(t, completed=1, total=1)
                _status(f"OpenCorporates → [bold]{len(subs_oc)}[/bold] corporate matches")

                # DuckDuckGo news
                t = progress.add_task("DuckDuckGo acquisition news", total=None)
                news = duckduckgo_acquisition_news(args.company, session)
                progress.update(t, completed=1, total=1)
                _status(f"News headlines → [bold]{len(news)}[/bold] results")

            render_subsidiaries_table(subs_wiki, f"Wikipedia Subsidiaries — {args.company}")
            render_opencorporates_table(subs_oc)
            render_news_table(news)

    # ====================================================================
    # SUMMARY & OUTPUT
    # ====================================================================
    render_summary(domain, args.company, all_domains, live_hosts, subs_wiki, subs_oc)

    write_results(
        args.output, domain, args.company,
        all_domains, live_hosts, subs_wiki, subs_oc, news,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n\n  [bold yellow]⚠[/bold yellow]  Interrupted by user.\n")
        sys.exit(0)
