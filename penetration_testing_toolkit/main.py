"""
Penetration Testing Toolkit
=============================
A modular, educational cybersecurity toolkit built with Python.
For authorized testing and educational purposes only.

Author  : Penetration Testing Toolkit
Version : 1.0.0
"""

import os
import sys
import json
import time
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.text import Text
from rich.align import Align
from rich.rule import Rule
from rich import box

# ── Import all toolkit modules ──────────────────────────────────────────────
from modules.port_scanner     import run_port_scan
from modules.banner_grabber   import run_banner_grab
from modules.dns_lookup       import run_dns_lookup
from modules.whois_lookup     import run_whois_lookup
from modules.subdomain_scanner import run_subdomain_scan
from modules.ping_sweep       import run_ping_sweep

console = Console()

# ── ASCII Art Banner ─────────────────────────────────────────────────────────
ASCII_BANNER = r"""
 ██████╗ ███████╗███╗   ██╗    ████████╗███████╗███████╗████████╗
██╔════╝ ██╔════╝████╗  ██║    ╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝
██║  ███╗█████╗  ██╔██╗ ██║       ██║   █████╗  ███████╗   ██║
██║   ██║██╔══╝  ██║╚██╗██║       ██║   ██╔══╝  ╚════██║   ██║
╚██████╔╝███████╗██║ ╚████║       ██║   ███████╗███████║   ██║
 ╚═════╝ ╚══════╝╚═╝  ╚═══╝       ╚═╝   ╚══════╝╚══════╝   ╚═╝

    ██████╗ ███████╗███╗   ██╗    ████████╗ ██████╗  ██████╗ ██╗     ██╗  ██╗██╗████████╗
    ██╔══██╗██╔════╝████╗  ██║    ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██║ ██╔╝██║╚══██╔══╝
    ██████╔╝█████╗  ██╔██╗ ██║       ██║   ██║   ██║██║   ██║██║     █████╔╝ ██║   ██║
    ██╔═══╝ ██╔══╝  ██║╚██╗██║       ██║   ██║   ██║██║   ██║██║     ██╔═██╗ ██║   ██║
    ██║     ███████╗██║ ╚████║       ██║   ╚██████╔╝╚██████╔╝███████╗██║  ██╗██║   ██║
    ╚═╝     ╚══════╝╚═╝  ╚═══╝       ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝   ╚═╝
"""

MENU_ITEMS = [
    ("[1]", "Port Scanner",       "Scan open TCP ports on a target host"),
    ("[2]", "Banner Grabber",     "Retrieve service banners from open ports"),
    ("[3]", "DNS Lookup",         "Resolve DNS records for a domain"),
    ("[4]", "WHOIS Lookup",       "Fetch domain registration information"),
    ("[5]", "Subdomain Scanner",  "Discover active subdomains"),
    ("[6]", "Ping Sweep",         "Find active hosts on a network range"),
    ("[7]", "View Reports",       "Browse saved scan reports"),
    ("[8]", "Help",               "Show usage information"),
    ("[9]", "Exit",               "Quit the toolkit"),
]

# ── Session-level scan result storage ────────────────────────────────────────
session_results = {
    "port_scan":       None,
    "banner_grab":     None,
    "dns_lookup":      None,
    "whois_lookup":    None,
    "subdomain_scan":  None,
    "ping_sweep":      None,
}


# ═══════════════════════════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def print_banner():
    """Print the toolkit's ASCII art banner and version info."""
    console.clear()
    console.print(Text(ASCII_BANNER, style="bold green"), justify="center")
    console.print(Align.center(
        Panel(
            "[bold yellow]⚠  FOR EDUCATIONAL AND AUTHORIZED TESTING ONLY  ⚠[/bold yellow]\n"
            "[dim white]Always obtain written permission before scanning any system you do not own.[/dim white]",
            border_style="yellow",
            padding=(0, 4)
        )
    ))
    console.print()


def print_menu():
    """Render the interactive main menu."""
    table = Table(
        box=box.DOUBLE_EDGE,
        border_style="bright_green",
        show_header=False,
        padding=(0, 2),
        title="[bold cyan] MAIN MENU [/bold cyan]",
        title_style="bold cyan"
    )
    table.add_column("Option",      style="bold yellow",      width=8,  justify="center")
    table.add_column("Module",      style="bold white",       width=22)
    table.add_column("Description", style="dim white",        width=48)

    for option, name, desc in MENU_ITEMS:
        table.add_row(option, name, desc)

    console.print(Align.center(table))
    console.print()


def prompt_target(label: str = "Enter target") -> str:
    """Prompt the user for a target and validate it's not empty."""
    while True:
        target = Prompt.ask(f"[bold cyan]  {label}[/bold cyan]").strip()
        if target:
            return target
        console.print("[bold red]  [!] Target cannot be empty. Try again.[/bold red]")


def show_ethical_warning():
    """Display the ethical use warning before each scan."""
    console.print(Panel(
        "[bold yellow]⚠  ETHICAL USE REMINDER[/bold yellow]\n\n"
        "[white]This tool is for [bold green]authorized penetration testing[/bold green] and "
        "[bold green]educational purposes only[/bold green].\n"
        "Scanning systems without explicit written permission is [bold red]illegal[/bold red] "
        "in most jurisdictions.\n\n"
        "By continuing you confirm that you have [bold cyan]authorization[/bold cyan] "
        "to test the target.[/white]",
        border_style="yellow",
        padding=(1, 4)
    ))
    if not Confirm.ask("[bold yellow]  Do you confirm you have authorization to scan this target?[/bold yellow]"):
        console.print("[bold red]  Scan cancelled.[/bold red]")
        return False
    return True


# ═══════════════════════════════════════════════════════════════════════════
#  REPORT SYSTEM
# ═══════════════════════════════════════════════════════════════════════════

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def save_report(scan_type: str, data: dict):
    """
    Save a scan result as a JSON report in the reports/ directory.

    Args:
        scan_type: Type of scan (e.g., 'port_scan')
        data     : Scan result dictionary
    """
    if not data:
        return

    os.makedirs(REPORTS_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"{scan_type}_{timestamp}.json"
    filepath  = os.path.join(REPORTS_DIR, filename)

    # Convert any non-serialisable objects to strings
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, default=str)
        console.print(f"\n[bold green]  ✓ Report saved:[/bold green] [white]reports/{filename}[/white]")
    except Exception as e:
        console.print(f"[bold red]  [!] Failed to save report: {e}[/bold red]")


def view_reports():
    """List and optionally display saved reports."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    files = sorted(
        [f for f in os.listdir(REPORTS_DIR) if f.endswith(".json")],
        reverse=True  # newest first
    )

    if not files:
        console.print(Panel(
            "[yellow]No reports found yet.\nRun a scan and the report will be saved automatically.[/yellow]",
            title="[bold white] REPORTS [/bold white]",
            border_style="yellow"
        ))
        return

    table = Table(
        title="[bold green] Saved Reports [/bold green]",
        box=box.ROUNDED,
        border_style="green",
        header_style="bold cyan"
    )
    table.add_column("#",        style="bold yellow", width=5,  justify="center")
    table.add_column("FILENAME", style="bold white",  width=50)
    table.add_column("SIZE",     style="dim white",   width=12, justify="right")

    for i, fname in enumerate(files, 1):
        fpath = os.path.join(REPORTS_DIR, fname)
        size  = os.path.getsize(fpath)
        table.add_row(str(i), fname, f"{size:,} B")

    console.print(table)

    choice = Prompt.ask(
        "\n[bold cyan]  Enter report number to view (or press Enter to go back)[/bold cyan]",
        default=""
    ).strip()

    if choice.isdigit():
        idx = int(choice) - 1
        if 0 <= idx < len(files):
            fpath = os.path.join(REPORTS_DIR, files[idx])
            try:
                with open(fpath, encoding="utf-8") as f:
                    content = json.load(f)
                console.print(Panel(
                    json.dumps(content, indent=2, default=str),
                    title=f"[bold green] {files[idx]} [/bold green]",
                    border_style="green"
                ))
            except Exception as e:
                console.print(f"[bold red][!] Could not read report: {e}[/bold red]")
        else:
            console.print("[bold red][!] Invalid selection.[/bold red]")


# ═══════════════════════════════════════════════════════════════════════════
#  HELP SCREEN
# ═══════════════════════════════════════════════════════════════════════════

def show_help():
    """Display usage information and tips."""
    console.print(Panel(
        "[bold cyan]PENETRATION TESTING TOOLKIT — HELP[/bold cyan]\n\n"

        "[bold yellow]MODULES[/bold yellow]\n"
        "  [bold white]1. Port Scanner[/bold white]      — Enter an IP or hostname. Choose common/full/all port range.\n"
        "  [bold white]2. Banner Grabber[/bold white]    — Enter an IP or hostname. Grabs banners from well-known ports.\n"
        "  [bold white]3. DNS Lookup[/bold white]        — Enter a domain (e.g. example.com). Fetches A, MX, NS, TXT records.\n"
        "  [bold white]4. WHOIS Lookup[/bold white]      — Enter a domain or IP. Shows registrar and ownership info.\n"
        "  [bold white]5. Subdomain Scanner[/bold white] — Enter a base domain. Probes ~80 common subdomain prefixes.\n"
        "  [bold white]6. Ping Sweep[/bold white]        — Enter an IP, CIDR (192.168.1.0/24), or range (192.168.1.1-50).\n\n"

        "[bold yellow]SAFE TEST TARGETS[/bold yellow]\n"
        "  [dim green]scanme.nmap.org[/dim green]     — Maintained by nmap for testing (always authorised)\n"
        "  [dim green]example.com[/dim green]         — IANA's placeholder domain (DNS/WHOIS safe)\n"
        "  [dim green]127.0.0.1[/dim green]           — Your own machine (always authorised)\n"
        "  [dim green]192.168.x.x[/dim green]         — Your own LAN (if you own it)\n\n"

        "[bold yellow]REPORTS[/bold yellow]\n"
        "  All scans are auto-saved as JSON files in the [bold white]reports/[/bold white] folder.\n"
        "  Use option [bold white][7][/bold white] to browse and view them.\n\n"

        "[bold yellow]ETHICAL RULES[/bold yellow]\n"
        "  [bold red]•[/bold red] Never scan systems you do not own or have written permission to test.\n"
        "  [bold red]•[/bold red] Unauthorised scanning may be illegal under the Computer Fraud and Abuse Act\n"
        "    and equivalent laws in your jurisdiction.\n"
        "  [bold red]•[/bold red] This toolkit is for learning and authorised engagements only.\n\n"

        "[bold yellow]DEPENDENCIES[/bold yellow]\n"
        "  [dim]pip install rich python-whois dnspython[/dim]",
        title="[bold white] HELP [/bold white]",
        border_style="cyan",
        padding=(1, 4)
    ))


# ═══════════════════════════════════════════════════════════════════════════
#  MENU HANDLERS
# ═══════════════════════════════════════════════════════════════════════════

def handle_port_scanner():
    if not show_ethical_warning():
        return
    target = prompt_target("Enter target IP or hostname")
    console.print("\n[bold cyan]  Port range options:[/bold cyan]")
    console.print("  [bold yellow][1][/bold yellow] Common ports (~30 key ports)")
    console.print("  [bold yellow][2][/bold yellow] Full range  (ports 1-1024)")
    console.print("  [bold yellow][3][/bold yellow] Extended    (ports 1-10000)\n")
    choice = Prompt.ask("[bold cyan]  Select range[/bold cyan]", choices=["1", "2", "3"], default="1")
    port_range = {"1": "common", "2": "full", "3": "all"}[choice]
    console.print()
    result = run_port_scan(target, port_range=port_range)
    session_results["port_scan"] = result
    if result:
        save_report("port_scan", result)


def handle_banner_grabber():
    if not show_ethical_warning():
        return
    target = prompt_target("Enter target IP or hostname")
    port_input = Prompt.ask(
        "[bold cyan]  Enter ports to probe (comma-separated, or press Enter for defaults)[/bold cyan]",
        default=""
    ).strip()
    if port_input:
        try:
            ports = [int(p.strip()) for p in port_input.split(",") if p.strip().isdigit()]
        except ValueError:
            console.print("[bold red]  [!] Invalid port list. Using defaults.[/bold red]")
            ports = None
    else:
        ports = None
    console.print()
    result = run_banner_grab(target, ports=ports)
    session_results["banner_grab"] = result
    if result:
        save_report("banner_grab", result)


def handle_dns_lookup():
    domain = prompt_target("Enter domain name (e.g. example.com)")
    console.print()
    result = run_dns_lookup(domain)
    session_results["dns_lookup"] = result
    if result:
        save_report("dns_lookup", result)


def handle_whois_lookup():
    target = prompt_target("Enter domain or IP address")
    console.print()
    result = run_whois_lookup(target)
    session_results["whois_lookup"] = result
    if result:
        save_report("whois_lookup", result)


def handle_subdomain_scanner():
    if not show_ethical_warning():
        return
    domain = prompt_target("Enter base domain (e.g. example.com)")
    console.print()
    result = run_subdomain_scan(domain)
    session_results["subdomain_scan"] = result
    if result:
        save_report("subdomain_scan", result)


def handle_ping_sweep():
    if not show_ethical_warning():
        return
    console.print(
        "\n[dim]  Formats: single IP [bold]192.168.1.1[/bold]  |  "
        "CIDR [bold]192.168.1.0/24[/bold]  |  "
        "range [bold]192.168.1.1-50[/bold][/dim]\n"
    )
    target = prompt_target("Enter target IP / range / CIDR")
    console.print()
    result = run_ping_sweep(target)
    session_results["ping_sweep"] = result
    if result:
        save_report("ping_sweep", result)


# ═══════════════════════════════════════════════════════════════════════════
#  SESSION STATISTICS DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════

def show_session_stats():
    """Display a summary of what's been scanned this session."""
    stats = []

    if session_results["port_scan"]:
        d = session_results["port_scan"]
        stats.append(("Port Scan",   d.get("target", "—"), f"{len(d.get('open_ports', []))} open ports"))

    if session_results["banner_grab"]:
        d = session_results["banner_grab"]
        stats.append(("Banner Grab", d.get("target", "—"), f"{d.get('banners_grabbed', 0)} banners"))

    if session_results["dns_lookup"]:
        d = session_results["dns_lookup"]
        stats.append(("DNS Lookup",  d.get("domain", "—"), f"{d.get('total_records', 0)} records"))

    if session_results["whois_lookup"]:
        d = session_results["whois_lookup"]
        stats.append(("WHOIS",       d.get("target", "—"), "Done"))

    if session_results["subdomain_scan"]:
        d = session_results["subdomain_scan"]
        stats.append(("Subdomain",   d.get("domain", "—"), f"{len(d.get('found', []))} found"))

    if session_results["ping_sweep"]:
        d = session_results["ping_sweep"]
        stats.append(("Ping Sweep",  d.get("target", "—"), f"{len(d.get('active_hosts', []))} active"))

    if not stats:
        return

    console.print(Rule("[dim cyan]Session Activity[/dim cyan]"))
    table = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan", padding=(0, 2))
    table.add_column("Module",  style="bold white",  width=14)
    table.add_column("Target",  style="dim white",   width=35)
    table.add_column("Result",  style="bold green",  width=20)

    for row in stats:
        table.add_row(*row)

    console.print(table)
    console.print()


# ═══════════════════════════════════════════════════════════════════════════
#  MAIN LOOP
# ═══════════════════════════════════════════════════════════════════════════

HANDLERS = {
    "1": handle_port_scanner,
    "2": handle_banner_grabber,
    "3": handle_dns_lookup,
    "4": handle_whois_lookup,
    "5": handle_subdomain_scanner,
    "6": handle_ping_sweep,
    "7": view_reports,
    "8": show_help,
}


def main():
    """Main entry point — runs the interactive menu loop."""
    print_banner()

    while True:
        try:
            show_session_stats()
            print_menu()

            choice = Prompt.ask(
                "[bold bright_green]  ┌─[bold cyan] TOOLKIT[/bold cyan]─[bold bright_green]▶[/bold bright_green]",
                choices=["1","2","3","4","5","6","7","8","9"],
                show_choices=False
            ).strip()

            console.print()

            if choice == "9":
                console.print(Panel(
                    "[bold green]Thank you for using the Penetration Testing Toolkit!\n"
                    "[dim]Stay ethical. Stay legal. Stay curious.[/dim][/bold green]",
                    border_style="green",
                    padding=(1, 4)
                ))
                sys.exit(0)

            handler = HANDLERS.get(choice)
            if handler:
                handler()

            console.print()
            Prompt.ask("[dim]  Press Enter to return to menu[/dim]", default="")
            print_banner()

        except KeyboardInterrupt:
            console.print("\n\n[bold yellow]  [Ctrl+C] Interrupted — returning to menu.[/bold yellow]\n")
            time.sleep(0.5)
            print_banner()
        except Exception as e:
            console.print(f"\n[bold red]  [!] Unexpected error: {e}[/bold red]\n")
            time.sleep(1)


if __name__ == "__main__":
    main()
