"""
Ping Sweep Module
------------------
Discovers active hosts on a network by sending ICMP ping requests.
Works on both Windows and Linux/macOS by auto-detecting the OS.
"""

import subprocess
import platform
import concurrent.futures
import ipaddress
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeRemainingColumn
from rich import box
from datetime import datetime
import re
import socket

console = Console()

# Detect OS once at module load
IS_WINDOWS = platform.system().lower() == "windows"


def ping_host(ip: str) -> dict:
    """
    Ping a single IP address and return its status and response time.

    Args:
        ip: IP address string to ping

    Returns:
        dict with host status and response time
    """
    result = {"ip": ip, "active": False, "response_time": None, "hostname": ""}

    try:
        if IS_WINDOWS:
            # Windows: ping -n 1 -w 1000 <ip>  (1 packet, 1000ms timeout)
            cmd = ["ping", "-n", "1", "-w", "1000", ip]
        else:
            # Linux/macOS: ping -c 1 -W 1 <ip>  (1 packet, 1 second timeout)
            cmd = ["ping", "-c", "1", "-W", "1", ip]

        output = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=3
        )

        raw_output = output.stdout + output.stderr

        if output.returncode == 0:
            result["active"] = True

            # Extract response time from ping output
            time_match = re.search(r"[Tt]ime[=<](\d+\.?\d*)\s*ms", raw_output)
            if time_match:
                result["response_time"] = float(time_match.group(1))

            # Try reverse DNS lookup for hostname
            try:
                result["hostname"] = socket.gethostbyaddr(ip)[0]
            except socket.herror:
                result["hostname"] = ""

    except subprocess.TimeoutExpired:
        result["active"] = False
    except FileNotFoundError:
        # ping not found — shouldn't happen on any modern OS
        result["active"] = False
    except Exception:
        result["active"] = False

    return result


def parse_target_range(target: str) -> list:
    """
    Parse a target into a list of IP addresses.
    Supports:
      - Single IP:    '192.168.1.1'
      - CIDR range:   '192.168.1.0/24'
      - Hyphen range: '192.168.1.1-50'
      - Hostname:     'example.com'

    Returns:
        list of IP address strings
    """
    target = target.strip()
    ips = []

    try:
        # CIDR notation (e.g., 192.168.1.0/24)
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            # Limit to /16 or smaller for safety
            if network.num_addresses > 65536:
                console.print("[bold red][!] Network too large. Maximum /16 allowed.[/bold red]")
                return []
            ips = [str(ip) for ip in network.hosts()]

        # Hyphen range (e.g., 192.168.1.1-50)
        elif "-" in target and target.count(".") == 3:
            parts = target.rsplit(".", 1)
            base = parts[0]
            range_part = parts[1]
            if "-" in range_part:
                start, end = map(int, range_part.split("-"))
                ips = [f"{base}.{i}" for i in range(start, end + 1)]

        # Single IP or hostname
        else:
            resolved = socket.gethostbyname(target)
            ips = [resolved]

    except (ValueError, socket.gaierror) as e:
        console.print(f"[bold red][!] Invalid target: {e}[/bold red]")
        return []

    return ips


def run_ping_sweep(target: str, max_threads: int = 50) -> dict:
    """
    Perform a ping sweep against a target range.

    Args:
        target     : Single IP, CIDR, hyphen range, or hostname
        max_threads: Max concurrent ping threads

    Returns:
        dict with active hosts and scan stats
    """
    ips = parse_target_range(target)
    if not ips:
        return {}

    # Safety limit — no more than 1024 hosts per sweep
    if len(ips) > 1024:
        console.print(f"[bold yellow][~] Limiting sweep to 1024 hosts (requested {len(ips)})[/bold yellow]")
        ips = ips[:1024]

    scan_start = datetime.now()

    console.print(Panel(
        f"[bold cyan]Target  :[/bold cyan] [white]{target}[/white]\n"
        f"[bold cyan]Hosts   :[/bold cyan] [white]{len(ips)}[/white]\n"
        f"[bold cyan]Threads :[/bold cyan] [white]{max_threads}[/white]\n"
        f"[bold cyan]OS Mode :[/bold cyan] [white]{'Windows' if IS_WINDOWS else 'Linux/macOS'}[/white]",
        title="[bold green] PING SWEEP [/bold green]",
        border_style="green"
    ))

    active_hosts = []

    with Progress(
        SpinnerColumn(style="bold green"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=40, style="green", complete_style="bright_green"),
        TextColumn("[bold white]{task.completed}/{task.total}"),
        TimeRemainingColumn(),
        console=console,
        transient=True
    ) as progress:
        task = progress.add_task("[cyan]Sweeping hosts...", total=len(ips))

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(ping_host, ip): ip for ip in ips}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result["active"]:
                    active_hosts.append(result)
                progress.advance(task)

    active_hosts.sort(key=lambda x: list(map(int, x["ip"].split("."))))
    duration = (datetime.now() - scan_start).total_seconds()

    if active_hosts:
        table = Table(
            title=f"[bold green]Active Hosts[/bold green]",
            box=box.ROUNDED,
            border_style="green",
            header_style="bold cyan"
        )
        table.add_column("#",            style="bold yellow",  width=5,  justify="center")
        table.add_column("IP ADDRESS",   style="bold white",   width=20)
        table.add_column("HOSTNAME",     style="bold cyan",    width=35)
        table.add_column("RESPONSE",     style="bold green",   width=15, justify="right")

        for i, h in enumerate(active_hosts, 1):
            rt = f"{h['response_time']:.1f} ms" if h["response_time"] else "< 1 ms"
            table.add_row(str(i), h["ip"], h["hostname"] or "[dim]—[/dim]", rt)

        console.print(table)
    else:
        console.print("[bold yellow][~] No active hosts found in the sweep range.[/bold yellow]")

    console.print(Panel(
        f"[bold green]Active Hosts:[/bold green] [white]{len(active_hosts)}[/white]\n"
        f"[bold red]Silent Hosts:[/bold red] [white]{len(ips) - len(active_hosts)}[/white]\n"
        f"[bold cyan]Total Probed:[/bold cyan] [white]{len(ips)}[/white]\n"
        f"[bold cyan]Duration    :[/bold cyan] [white]{duration:.2f}s[/white]",
        title="[bold white] SWEEP SUMMARY [/bold white]",
        border_style="cyan"
    ))

    return {
        "target": target,
        "active_hosts": active_hosts,
        "total_probed": len(ips),
        "duration": duration,
        "scan_time": scan_start.strftime("%Y-%m-%d %H:%M:%S")
    }
