"""
Banner Grabber Module
----------------------
Connects to open ports and retrieves service banners.
Useful for fingerprinting running services and software versions.
"""

import socket
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from datetime import datetime

console = Console()

# Protocol-specific probe strings to elicit banners from common services
PROBES = {
    21:  b"",                               # FTP sends banner on connect
    22:  b"",                               # SSH sends banner on connect
    25:  b"EHLO toolkit\r\n",              # SMTP EHLO greeting
    80:  b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    110: b"",                               # POP3 sends banner on connect
    143: b"",                               # IMAP sends banner on connect
    443: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    3306: b"",                              # MySQL sends banner on connect
    8080: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
}

# Default probe for unknown services
DEFAULT_PROBE = b"\r\n"


def grab_banner(host: str, port: int, timeout: float = 3.0) -> dict:
    """
    Connect to a port and attempt to retrieve the service banner.

    Args:
        host   : Target IP or hostname
        port   : Target port number
        timeout: Connection timeout in seconds

    Returns:
        dict with banner information
    """
    result = {
        "port": port,
        "banner": "",
        "status": "closed",
        "service_hint": ""
    }

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        result["status"] = "open"

        # Choose the appropriate probe for this port
        probe = PROBES.get(port, DEFAULT_PROBE)
        if probe:
            sock.send(probe)

        # Receive up to 1024 bytes of banner data
        raw_banner = sock.recv(1024)
        banner = raw_banner.decode("utf-8", errors="ignore").strip()
        result["banner"] = banner

        # Attempt to identify the service from banner keywords
        banner_lower = banner.lower()
        if "ssh" in banner_lower:
            result["service_hint"] = "SSH Server"
        elif "ftp" in banner_lower:
            result["service_hint"] = "FTP Server"
        elif "http" in banner_lower:
            result["service_hint"] = "HTTP/Web Server"
        elif "smtp" in banner_lower or "220" in banner_lower:
            result["service_hint"] = "SMTP Mail Server"
        elif "pop3" in banner_lower or "+ok" in banner_lower:
            result["service_hint"] = "POP3 Mail Server"
        elif "mysql" in banner_lower:
            result["service_hint"] = "MySQL Database"
        elif "imap" in banner_lower or "* ok" in banner_lower:
            result["service_hint"] = "IMAP Mail Server"
        else:
            result["service_hint"] = "Unknown Service"

        sock.close()

    except socket.timeout:
        result["status"] = "timeout"
    except ConnectionRefusedError:
        result["status"] = "refused"
    except socket.gaierror:
        result["status"] = "hostname_error"
    except Exception as e:
        result["status"] = f"error: {str(e)[:40]}"

    return result


def run_banner_grab(target: str, ports: list = None) -> dict:
    """
    Run banner grabbing against a list of ports on the target.

    Args:
        target: IP address or hostname
        ports : List of ports to probe (defaults to common ports)

    Returns:
        dict with all banner grab results
    """
    if ports is None:
        ports = [21, 22, 23, 25, 80, 110, 143, 443, 3306, 8080, 8443]

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        console.print(f"[bold red][!] Cannot resolve hostname: {target}[/bold red]")
        return {}

    scan_start = datetime.now()

    console.print(Panel(
        f"[bold cyan]Target:[/bold cyan] [white]{target}[/white]  ([dim]{ip}[/dim])\n"
        f"[bold cyan]Ports :[/bold cyan] [white]{', '.join(map(str, ports))}[/white]",
        title="[bold green] BANNER GRABBER [/bold green]",
        border_style="green"
    ))

    results = []
    grabbed = 0

    for port in ports:
        console.print(f"  [dim cyan]→ Probing port {port}...[/dim cyan]", end="\r")
        res = grab_banner(ip, port)
        results.append(res)
        if res["banner"]:
            grabbed += 1

    # Build result table
    table = Table(
        title=f"[bold green]Banner Grab Results: {target}[/bold green]",
        box=box.ROUNDED,
        border_style="green",
        header_style="bold cyan",
        show_lines=True
    )
    table.add_column("PORT",         style="bold yellow", width=8,  justify="center")
    table.add_column("STATUS",       style="bold white",  width=12, justify="center")
    table.add_column("SERVICE HINT", style="bold cyan",   width=20)
    table.add_column("BANNER",       style="white",       width=60)

    for r in results:
        status_color = "bold green" if r["status"] == "open" else "bold red"
        banner_display = r["banner"][:80].replace("\n", " ") if r["banner"] else "[dim]No banner[/dim]"
        table.add_row(
            str(r["port"]),
            f"[{status_color}]{r['status'].upper()}[/{status_color}]",
            r["service_hint"] or "[dim]—[/dim]",
            banner_display
        )

    console.print(table)

    duration = (datetime.now() - scan_start).total_seconds()
    console.print(Panel(
        f"[bold green]Banners Grabbed:[/bold green] [white]{grabbed}[/white]\n"
        f"[bold cyan]Duration       :[/bold cyan] [white]{duration:.2f}s[/white]",
        title="[bold white] SUMMARY [/bold white]",
        border_style="cyan"
    ))

    return {
        "target": target,
        "ip": ip,
        "results": results,
        "banners_grabbed": grabbed,
        "scan_time": scan_start.strftime("%Y-%m-%d %H:%M:%S")
    }
