"""
DNS Lookup Module
------------------
Resolves domain names and fetches various DNS record types.
Useful for reconnaissance and mapping a target's DNS infrastructure.
"""

import socket
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from datetime import datetime

console = Console()

# DNS record types to query (using dnspython if available, else socket fallback)
DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def _query_with_dnspython(domain: str) -> dict:
    """Use dnspython library for rich DNS queries."""
    import dns.resolver
    import dns.exception

    records = {}
    for rtype in DNS_RECORD_TYPES:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            records[rtype] = [str(r) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.exception.Timeout, dns.resolver.NoNameservers,
                Exception):
            records[rtype] = []
    return records


def _query_with_socket(domain: str) -> dict:
    """Fallback DNS query using only Python's socket module."""
    records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": [], "SOA": []}
    try:
        # A records
        infos = socket.getaddrinfo(domain, None)
        for info in infos:
            addr = info[4][0]
            if ":" in addr and addr not in records["AAAA"]:
                records["AAAA"].append(addr)
            elif "." in addr and addr not in records["A"]:
                records["A"].append(addr)
    except socket.gaierror:
        pass
    return records


def run_dns_lookup(domain: str) -> dict:
    """
    Perform a comprehensive DNS lookup on the given domain.

    Args:
        domain: Domain name to look up (e.g., 'example.com')

    Returns:
        dict containing all discovered DNS records
    """
    # Validate and clean the input domain
    domain = domain.strip().lower()
    if domain.startswith("http://"):
        domain = domain[7:]
    if domain.startswith("https://"):
        domain = domain[8:]
    domain = domain.split("/")[0]  # Remove any path

    scan_start = datetime.now()

    console.print(Panel(
        f"[bold cyan]Domain:[/bold cyan] [white]{domain}[/white]",
        title="[bold green] DNS LOOKUP [/bold green]",
        border_style="green"
    ))

    # Try dnspython first, fall back to socket
    try:
        import dns.resolver
        records = _query_with_dnspython(domain)
        method = "dnspython"
    except ImportError:
        console.print("[bold yellow][~] dnspython not found — using socket fallback (limited records)[/bold yellow]")
        records = _query_with_socket(domain)
        method = "socket"

    # Resolve IP for display
    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror:
        ip = "unresolvable"

    # Build the results table
    table = Table(
        title=f"[bold green]DNS Records for {domain}[/bold green]",
        box=box.ROUNDED,
        border_style="green",
        header_style="bold cyan",
        show_lines=True
    )
    table.add_column("RECORD TYPE", style="bold yellow",  width=14, justify="center")
    table.add_column("VALUE",       style="bold white",   width=70)

    total_records = 0
    for rtype, values in records.items():
        if values:
            for i, val in enumerate(values):
                if i == 0:
                    table.add_row(rtype, val)
                else:
                    table.add_row("", val)
            total_records += len(values)
        else:
            table.add_row(rtype, "[dim]No record found[/dim]")

    console.print(table)

    # Reverse DNS lookup on the primary IP
    reverse_dns = ""
    if ip != "unresolvable":
        try:
            reverse_dns = socket.gethostbyaddr(ip)[0]
        except socket.herror:
            reverse_dns = "No reverse DNS"

    # Extra info panel
    console.print(Panel(
        f"[bold cyan]Primary IP   :[/bold cyan] [white]{ip}[/white]\n"
        f"[bold cyan]Reverse DNS  :[/bold cyan] [white]{reverse_dns or 'N/A'}[/white]\n"
        f"[bold cyan]Total Records:[/bold cyan] [white]{total_records}[/white]\n"
        f"[bold cyan]Method       :[/bold cyan] [white]{method}[/white]",
        title="[bold white] DNS SUMMARY [/bold white]",
        border_style="cyan"
    ))

    return {
        "domain": domain,
        "ip": ip,
        "reverse_dns": reverse_dns,
        "records": records,
        "total_records": total_records,
        "scan_time": scan_start.strftime("%Y-%m-%d %H:%M:%S")
    }
