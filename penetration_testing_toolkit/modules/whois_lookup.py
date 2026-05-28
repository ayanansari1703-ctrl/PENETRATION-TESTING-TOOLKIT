"""
WHOIS Lookup Module
--------------------
Retrieves WHOIS registration data for domains and IP addresses.
Shows registrar details, creation/expiry dates, name servers, etc.
"""

import socket
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from datetime import datetime

console = Console()


def _format_date(value) -> str:
    """Convert various date formats to a readable string."""
    if value is None:
        return "N/A"
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value)


def run_whois_lookup(target: str) -> dict:
    """
    Perform a WHOIS lookup on a domain or IP address.

    Args:
        target: Domain name or IP address

    Returns:
        dict with WHOIS information
    """
    target = target.strip().lower()
    # Strip protocol/path if accidentally included
    if target.startswith(("http://", "https://")):
        target = target.split("//")[1].split("/")[0]

    scan_start = datetime.now()

    console.print(Panel(
        f"[bold cyan]Target:[/bold cyan] [white]{target}[/white]",
        title="[bold green] WHOIS LOOKUP [/bold green]",
        border_style="green"
    ))

    # Resolve IP for display
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        ip = target  # Target might already be an IP

    data = {}

    try:
        import whois as python_whois

        console.print("[dim cyan]  → Querying WHOIS servers...[/dim cyan]")
        w = python_whois.whois(target)

        # Extract fields from the whois object
        data = {
            "Domain Name":      getattr(w, "domain_name", "N/A"),
            "Registrar":        getattr(w, "registrar", "N/A"),
            "Creation Date":    _format_date(getattr(w, "creation_date", None)),
            "Expiration Date":  _format_date(getattr(w, "expiration_date", None)),
            "Updated Date":     _format_date(getattr(w, "updated_date", None)),
            "Status":           getattr(w, "status", "N/A"),
            "Name Servers":     getattr(w, "name_servers", "N/A"),
            "Registrant Name":  getattr(w, "name", "N/A"),
            "Registrant Org":   getattr(w, "org", "N/A"),
            "Registrant Email": getattr(w, "emails", "N/A"),
            "Country":          getattr(w, "country", "N/A"),
            "DNSSEC":           getattr(w, "dnssec", "N/A"),
        }

    except ImportError:
        console.print("[bold yellow][~] python-whois not installed. Showing basic info only.[/bold yellow]")
        data = {
            "Target": target,
            "Resolved IP": ip,
            "Note": "Install python-whois for full WHOIS data: pip install python-whois"
        }
    except Exception as e:
        console.print(f"[bold yellow][~] WHOIS query failed: {str(e)[:80]}[/bold yellow]")
        data = {
            "Target": target,
            "Resolved IP": ip,
            "Error": str(e)[:100]
        }

    # Display in a rich table
    table = Table(
        title=f"[bold green]WHOIS Information: {target}[/bold green]",
        box=box.ROUNDED,
        border_style="green",
        header_style="bold cyan",
        show_lines=True
    )
    table.add_column("FIELD", style="bold cyan",  width=22)
    table.add_column("VALUE", style="bold white", width=68)

    for field, value in data.items():
        # Handle list values (e.g., multiple name servers)
        if isinstance(value, list):
            display = "\n".join(str(v) for v in value[:5])  # Limit to 5 items
            if len(value) > 5:
                display += f"\n[dim]... and {len(value) - 5} more[/dim]"
        else:
            display = str(value) if value else "[dim]N/A[/dim]"

        # Trim very long values
        if len(display) > 200:
            display = display[:200] + "..."

        table.add_row(field, display)

    console.print(table)

    duration = (datetime.now() - scan_start).total_seconds()
    console.print(Panel(
        f"[bold cyan]Target  :[/bold cyan] [white]{target}[/white]\n"
        f"[bold cyan]Resolved:[/bold cyan] [white]{ip}[/white]\n"
        f"[bold cyan]Duration:[/bold cyan] [white]{duration:.2f}s[/white]",
        title="[bold white] WHOIS SUMMARY [/bold white]",
        border_style="cyan"
    ))

    return {
        "target": target,
        "ip": ip,
        "whois_data": data,
        "scan_time": scan_start.strftime("%Y-%m-%d %H:%M:%S")
    }
