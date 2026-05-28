"""
Port Scanner Module
-------------------
Scans TCP ports on a target host using multi-threading.
Identifies open ports and their associated service names.
"""

import socket
import concurrent.futures
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeRemainingColumn
from rich.panel import Panel
from rich import box
from datetime import datetime

console = Console()

# Most commonly targeted ports with their service names
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt2", 27017: "MongoDB", 6379: "Redis",
    5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 2181: "Zookeeper",
    9200: "Elasticsearch", 11211: "Memcached",
}


def scan_single_port(host: str, port: int, timeout: float = 1.0) -> dict:
    """Try to connect to a single port and return its status."""
    result = {
        "port": port,
        "status": "closed",
        "service": COMMON_PORTS.get(port, "unknown"),
        "banner": ""
    }
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        # connect_ex returns 0 on success, errno otherwise
        if sock.connect_ex((host, port)) == 0:
            result["status"] = "open"
            try:
                # Quick banner grab attempt
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
                result["banner"] = banner[:80] if banner else ""
            except Exception:
                pass
        sock.close()
    except socket.gaierror:
        result["status"] = "error"
    except socket.error:
        result["status"] = "closed"
    return result


def run_port_scan(target: str, port_range: str = "common", max_threads: int = 100) -> dict:
    """
    Run a full multi-threaded port scan.

    Args:
        target     : IP address or hostname
        port_range : 'common' | 'full' (1-1024) | 'all' (1-10000)
        max_threads: Thread pool size
    Returns:
        dict with scan results
    """
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        console.print(f"[bold red][!] Cannot resolve hostname: {target}[/bold red]")
        return {}

    if port_range == "full":
        ports = list(range(1, 1025))
    elif port_range == "all":
        ports = list(range(1, 10001))
    else:
        ports = list(COMMON_PORTS.keys())

    scan_start = datetime.now()

    console.print(Panel(
        f"[bold cyan]Target :[/bold cyan] [white]{target}[/white]  ([dim]{ip}[/dim])\n"
        f"[bold cyan]Mode   :[/bold cyan] [white]{port_range.upper()}[/white]\n"
        f"[bold cyan]Ports  :[/bold cyan] [white]{len(ports)} ports[/white]\n"
        f"[bold cyan]Threads:[/bold cyan] [white]{max_threads}[/white]",
        title="[bold green] PORT SCANNER [/bold green]",
        border_style="green"
    ))

    open_ports = []
    closed_count = 0
    error_count = 0

    with Progress(
        SpinnerColumn(style="bold green"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=40, style="green", complete_style="bright_green"),
        TextColumn("[bold white]{task.completed}/{task.total}"),
        TimeRemainingColumn(),
        console=console,
        transient=True
    ) as progress:
        task = progress.add_task("[cyan]Scanning ports...", total=len(ports))

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_port = {
                executor.submit(scan_single_port, ip, port): port
                for port in ports
            }
            for future in concurrent.futures.as_completed(future_to_port):
                result = future.result()
                if result["status"] == "open":
                    open_ports.append(result)
                elif result["status"] == "error":
                    error_count += 1
                else:
                    closed_count += 1
                progress.advance(task)

    scan_end = datetime.now()
    duration = (scan_end - scan_start).total_seconds()
    open_ports.sort(key=lambda x: x["port"])

    if open_ports:
        table = Table(
            title=f"[bold green]Open Ports on {target}[/bold green]",
            box=box.ROUNDED,
            border_style="green",
            header_style="bold cyan"
        )
        table.add_column("PORT",    style="bold yellow", width=10, justify="center")
        table.add_column("STATUS",  style="bold green",  width=12, justify="center")
        table.add_column("SERVICE", style="bold white",  width=20)
        table.add_column("BANNER",  style="dim white",   width=50)

        for r in open_ports:
            table.add_row(
                str(r["port"]),
                "[bold green]OPEN[/bold green]",
                r["service"].upper(),
                r["banner"][:50] if r["banner"] else "[dim]No banner[/dim]"
            )
        console.print(table)
    else:
        console.print("[bold yellow][~] No open ports found in the scanned range.[/bold yellow]")

    console.print(Panel(
        f"[bold green]Open Ports :[/bold green]  [bright_white]{len(open_ports)}[/bright_white]\n"
        f"[bold red]Closed Ports:[/bold red] [bright_white]{closed_count}[/bright_white]\n"
        f"[bold yellow]Errors     :[/bold yellow]  [bright_white]{error_count}[/bright_white]\n"
        f"[bold cyan]Duration   :[/bold cyan]  [bright_white]{duration:.2f}s[/bright_white]",
        title="[bold white] SCAN SUMMARY [/bold white]",
        border_style="cyan"
    ))

    return {
        "target": target,
        "ip": ip,
        "open_ports": open_ports,
        "total_scanned": len(ports),
        "duration": duration,
        "scan_time": scan_start.strftime("%Y-%m-%d %H:%M:%S")
    }
