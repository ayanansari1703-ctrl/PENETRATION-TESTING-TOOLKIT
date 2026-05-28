"""
Subdomain Scanner Module
-------------------------
Probes a list of common subdomain prefixes to discover live subdomains.
Uses DNS resolution to check if each subdomain exists.
"""

import socket
import concurrent.futures
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeRemainingColumn
from rich import box
from datetime import datetime

console = Console()

# Common subdomain wordlist — extended for better coverage
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "imap", "test", "dev", "staging", "admin", "portal", "api", "secure", "vpn",
    "remote", "mobile", "m", "app", "shop", "store", "blog", "cdn", "static",
    "media", "img", "images", "video", "docs", "wiki", "help", "support", "forum",
    "login", "auth", "sso", "beta", "alpha", "demo", "server", "web", "cloud",
    "backup", "db", "database", "mysql", "sql", "monitor", "metrics", "stats",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "deploy", "hub", "proxy",
    "gateway", "lb", "load", "download", "upload", "files", "assets", "ws",
    "socket", "stream", "live", "news", "status", "health", "ping", "dns",
    "mx", "mail2", "smtp2", "email", "cpanel", "whm", "plesk", "autodiscover",
    "autoconfig", "jira", "confluence", "slack", "office", "exchange",
]


def resolve_subdomain(subdomain: str, domain: str, timeout: float = 2.0) -> dict:
    """
    Try to resolve a subdomain to an IP address.

    Args:
        subdomain: The prefix (e.g., 'www')
        domain   : The base domain (e.g., 'example.com')
        timeout  : Socket timeout

    Returns:
        dict with subdomain and resolved IP (or None if not found)
    """
    full_host = f"{subdomain}.{domain}"
    socket.setdefaulttimeout(timeout)
    try:
        ip = socket.gethostbyname(full_host)
        return {"subdomain": full_host, "ip": ip, "active": True}
    except socket.gaierror:
        return {"subdomain": full_host, "ip": None, "active": False}
    except Exception:
        return {"subdomain": full_host, "ip": None, "active": False}


def run_subdomain_scan(domain: str, max_threads: int = 50, wordlist: list = None) -> dict:
    """
    Scan for active subdomains of the given domain.

    Args:
        domain     : Base domain (e.g., 'example.com')
        max_threads: Concurrent DNS resolution threads
        wordlist   : Custom list of subdomain prefixes (uses built-in if None)

    Returns:
        dict with active subdomains found
    """
    # Clean the domain input
    domain = domain.strip().lower()
    if domain.startswith(("http://", "https://")):
        domain = domain.split("//")[1].split("/")[0]
    if domain.startswith("www."):
        domain = domain[4:]

    subdomains = wordlist if wordlist else COMMON_SUBDOMAINS
    scan_start = datetime.now()

    console.print(Panel(
        f"[bold cyan]Target Domain:[/bold cyan] [white]{domain}[/white]\n"
        f"[bold cyan]Wordlist Size :[/bold cyan] [white]{len(subdomains)} entries[/white]\n"
        f"[bold cyan]Threads       :[/bold cyan] [white]{max_threads}[/white]",
        title="[bold green] SUBDOMAIN SCANNER [/bold green]",
        border_style="green"
    ))

    found = []

    with Progress(
        SpinnerColumn(style="bold green"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=40, style="green", complete_style="bright_green"),
        TextColumn("[bold white]{task.completed}/{task.total}"),
        TimeRemainingColumn(),
        console=console,
        transient=True
    ) as progress:
        task = progress.add_task("[cyan]Probing subdomains...", total=len(subdomains))

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {
                executor.submit(resolve_subdomain, sub, domain): sub
                for sub in subdomains
            }
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result["active"]:
                    found.append(result)
                progress.advance(task)

    found.sort(key=lambda x: x["subdomain"])
    duration = (datetime.now() - scan_start).total_seconds()

    if found:
        table = Table(
            title=f"[bold green]Active Subdomains of {domain}[/bold green]",
            box=box.ROUNDED,
            border_style="green",
            header_style="bold cyan"
        )
        table.add_column("#",         style="bold yellow", width=5,  justify="center")
        table.add_column("SUBDOMAIN", style="bold white",  width=45)
        table.add_column("IP ADDRESS",style="bold cyan",   width=20)

        for i, r in enumerate(found, 1):
            table.add_row(str(i), r["subdomain"], r["ip"])

        console.print(table)
    else:
        console.print("[bold yellow][~] No active subdomains found.[/bold yellow]")

    console.print(Panel(
        f"[bold green]Found   :[/bold green] [white]{len(found)} subdomains[/white]\n"
        f"[bold cyan]Probed  :[/bold cyan] [white]{len(subdomains)} entries[/white]\n"
        f"[bold cyan]Duration:[/bold cyan] [white]{duration:.2f}s[/white]",
        title="[bold white] SCAN SUMMARY [/bold white]",
        border_style="cyan"
    ))

    return {
        "domain": domain,
        "found": found,
        "total_probed": len(subdomains),
        "duration": duration,
        "scan_time": scan_start.strftime("%Y-%m-%d %H:%M:%S")
    }
