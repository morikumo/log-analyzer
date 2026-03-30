import re
from datetime import datetime
from dataclasses import dataclass
from typing import Optional

@dataclass
class LogEntry:
    timestamp:  Optional[datetime]
    hostname:   str
    service:    str
    pid:        Optional[int]
    message:    str
    raw:        str
    source_ip:  Optional[str] = None
    username:   Optional[str] = None
    event_type: Optional[str] = None

LOG_PATTERN  = re.compile(
    r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'
)
IP_PATTERN   = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3})')
USER_PATTERN = re.compile(r'(?:user|for|invalid user)\s+(\S+)', re.IGNORECASE)

def parse_line(line: str, year: int = None) -> Optional[LogEntry]:
    m = LOG_PATTERN.match(line.strip())
    if not m:
        return None

    ts_str, hostname, service, pid_str, message = m.groups()
    year = year or datetime.now().year

    try:
        ts = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        ts = None

    ip_match   = IP_PATTERN.search(message)
    user_match = USER_PATTERN.search(message)

    event_type = None
    msg_lower  = message.lower()
    if 'failed password' in msg_lower:
        event_type = 'AUTH_FAIL'
    elif 'accepted password' in msg_lower or 'accepted publickey' in msg_lower:
        event_type = 'AUTH_SUCCESS'
    elif 'invalid user' in msg_lower:
        event_type = 'INVALID_USER'
    elif 'new user' in msg_lower or 'useradd' in msg_lower:
        event_type = 'USER_CREATED'
    elif 'sudo' in msg_lower and 'command' in msg_lower:
        event_type = 'SUDO_EXEC'

    return LogEntry(
        timestamp  = ts,
        hostname   = hostname,
        service    = service,
        pid        = int(pid_str) if pid_str else None,
        message    = message,
        raw        = line.strip(),
        source_ip  = ip_match.group(1) if ip_match else None,
        username   = user_match.group(1) if user_match else None,
        event_type = event_type,
    )
    
def parse_file(filepath: str) -> list[LogEntry]:
    entries = []
    year    = datetime.now().year
    try:
        with open(filepath, 'r', errors='replace') as f:
            for line in f:
                entry = parse_line(line, year)
                if entry:
                    entries.append(entry)
    except FileNotFoundError:
        print(f"[ERREUR] Fichier introuvable : {filepath}")
    return entries

if __name__ == "__main__":
    import sys
    from rich.console import Console
    from rich.table import Table
    from rich import box

    console = Console()

    if len(sys.argv) < 2:
        console.print("[bold red]Usage:[/] python3 linux_parser.py <fichier.log>")
        sys.exit(1)

    entries = parse_file(sys.argv[1])

    table = Table(title="Log Analyzer — Résultats", box=box.ROUNDED, show_lines=True)
    table.add_column("Timestamp",  style="dim",         width=20)
    table.add_column("Event Type", style="cyan",        width=16)
    table.add_column("Source IP",  style="yellow",      width=16)
    table.add_column("Message",    style="white",       width=60)

    COLORS = {
        "AUTH_FAIL"    : "bold red",
        "AUTH_SUCCESS" : "bold green",
        "INVALID_USER" : "bold orange3",
        "USER_CREATED" : "bold magenta",
        "SUDO_EXEC"    : "bold yellow",
    }

    for e in entries:
        color     = COLORS.get(e.event_type, "white")
        event_str = f"[{color}]{e.event_type or 'N/A'}[/]"
        table.add_row(
            str(e.timestamp) if e.timestamp else "N/A",
            event_str,
            e.source_ip or "N/A",
            e.message[:60],
        )

    console.print(table)
    console.print(f"\n[dim]Total entrées parsées :[/] [bold white]{len(entries)}[/]")