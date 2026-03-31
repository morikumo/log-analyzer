import re
import sys
from datetime import datetime
from dataclasses import dataclass
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich import box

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

# Formats supportés
PATTERNS = [
    # Format ISO 8601 : 2026-03-22T12:35:01.116616+01:00 kali sshd[1234]: ...
    (
        re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[\d.+:]*)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'),
        lambda ts: datetime.fromisoformat(ts)
    ),
    # Format BSD : Dec 10 02:15:01 server sshd[1234]: ...
    (
        re.compile(r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)'),
        lambda ts: datetime.strptime(f"{datetime.now().year} {ts}", "%Y %b %d %H:%M:%S")
    ),
]

# Regex patterns for extracting IP addresses and usernames
IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
USER_PATTERN = re.compile(r'(?:user|username|for)\s+(?:\'(\w+)\'|(\w+))', re.IGNORECASE)

def detect_format(line: str):
    for pattern, ts_parser in PATTERNS:
        m = pattern.match(line.strip())
        if m:
            return pattern, ts_parser
    return None, None

def detect_event_type(message: str) -> Optional[str]:
    m = message.lower()

    # Authentification
    if 'failed password for root' in m:                          return 'AUTH_FAIL_ROOT'
    if 'failed password' in m:                                   return 'AUTH_FAIL'
    if 'authentication failure' in m:                            return 'AUTH_FAIL'
    if 'accepted password' in m or 'accepted publickey' in m:   return 'AUTH_SUCCESS'
    if 'invalid user' in m:                                      return 'INVALID_USER'
    if 'account locked' in m or 'maximum authentication' in m:  return 'AUTH_LOCKED'
    if 'connection closed' in m or 'disconnected' in m:         return 'AUTH_DISCONNECT'
    if 'too many authentication' in m:                           return 'AUTH_BRUTE'

    # Session
    if 'session opened' in m:                                    return 'SESSION_OPEN'
    if 'session closed' in m:                                    return 'SESSION_CLOSE'

    # SSH
    if 'invalid publickey' in m or 'publickey' in m and 'fail' in m: return 'SSH_KEY_FAIL'
    if 'tunnel' in m or 'forwarding' in m:                       return 'SSH_TUNNEL'
    if 'reverse mapping' in m or 'address mapping' in m:        return 'SSH_REVERSE_DNS'
    if 'bad protocol' in m or 'protocol error' in m:            return 'SSH_PROTO_ERROR'

    # Élévation de privilèges
    if 'sudo' in m and 'command' in m:                           return 'SUDO_EXEC'
    if 'sudo' in m and ('incorrect password' in m or 'not allowed' in m): return 'SUDO_FAIL'
    if 'su:' in m and 'root' in m:                               return 'SU_ROOT'
    if 'su:' in m and 'failed' in m:                             return 'SU_FAIL'
    if 'privilege' in m:                                         return 'PRIVILEGE_ESC'

    # Utilisateurs
    if 'new user' in m or 'useradd' in m:                        return 'USER_CREATED'
    if 'delete user' in m or 'userdel' in m:                     return 'USER_DELETED'
    if 'password changed' in m or 'passwd' in m:                 return 'PASSWD_CHANGE'
    if 'group added' in m or 'groupadd' in m:                    return 'GROUP_CREATED'
    if 'usermod' in m:                                            return 'USER_MODIFIED'

    # Système
    if 'started' in m and ('service' in m or 'unit' in m):      return 'SERVICE_START'
    if 'stopped' in m and ('service' in m or 'unit' in m):      return 'SERVICE_STOP'
    if 'failed' in m and ('service' in m or 'unit' in m):       return 'SERVICE_FAIL'
    if 'cron' in m and ('cmd' in m or 'exec' in m):             return 'CRON_EXEC'
    if 'reboot' in m or 'shutdown' in m:                         return 'SYSTEM_REBOOT'
    if 'kernel' in m and 'error' in m:                           return 'KERNEL_ERROR'
    if 'out of memory' in m or 'oom' in m:                       return 'OOM_KILL'
    if 'segfault' in m:                                           return 'SEGFAULT'
    if 'disk' in m and ('error' in m or 'full' in m):           return 'DISK_ERROR'

    # Paquets
    if 'apt' in m or 'dpkg' in m:
        if 'install' in m:                                        return 'PKG_INSTALL'
        if 'remove' in m or 'purge' in m:                        return 'PKG_REMOVE'

    # Réseau / Firewall
    if 'firewall' in m and 'block' in m:                         return 'FIREWALL_BLOCK'
    if 'iptables' in m:                                           return 'FIREWALL_RULE'
    if 'port scan' in m or 'nmap' in m:                          return 'PORT_SCAN'
    if 'connection refused' in m:                                 return 'CONN_REFUSED'
    if 'connection timeout' in m:                                 return 'CONN_TIMEOUT'
    if 'dns' in m and 'fail' in m:                               return 'DNS_FAIL'

    # Sécurité
    if 'malware' in m or 'virus' in m or 'trojan' in m:         return 'MALWARE_DETECTED'
    if 'rootkit' in m:                                            return 'ROOTKIT_DETECTED'
    if 'intrusion' in m:                                          return 'INTRUSION_DETECTED'
    if 'config' in m and ('change' in m or 'modif' in m):       return 'CONFIG_CHANGE'
    if 'certificate' in m and ('expire' in m or 'invalid' in m): return 'CERT_ERROR'
    if 'permission denied' in m:                                  return 'PERM_DENIED'

    return None

def parse_line(line: str, pattern=None, ts_parser=None) -> Optional[LogEntry]:
    if pattern is None:
        pattern, ts_parser = detect_format(line)
    if pattern is None:
        return None

    m = pattern.match(line.strip())
    if not m:
        return None

    ts_str, hostname, service, pid_str, message = m.groups()

    try:
        ts = ts_parser(ts_str)
    except ValueError:
        ts = None

    ip_match   = IP_PATTERN.search(message)
    user_match = USER_PATTERN.search(message)

    event_type = detect_event_type(message)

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
    pattern, ts_parser = None, None
    try:
        with open(filepath, 'r', errors='replace') as f:
            for line in f:
                if not line.strip():
                    continue
                if pattern is None:
                    pattern, ts_parser = detect_format(line)
                entry = parse_line(line, pattern, ts_parser)
                if entry:
                    entries.append(entry)
    except FileNotFoundError:
        print(f"[ERREUR] Fichier introuvable : {filepath}")
    return entries

if __name__ == "__main__":

    console = Console()

    if len(sys.argv) < 2:
        console.print("[bold red]Usage:[/] python3 linux_parser.py <fichier.log>")
        sys.exit(1)

    entries = parse_file(sys.argv[1])

    table = Table(title="Log Analyzer — Résultats", box=box.ROUNDED, show_lines=True)
    table.add_column("Timestamp",  width=26)
    table.add_column("Event Type", width=22)
    table.add_column("Source IP",  width=16)
    table.add_column("User",       width=12)
    table.add_column("Message",    width=55)

    SEVERITY = {
        # CRITICAL
        'AUTH_FAIL_ROOT'      : 'bold white on red',
        'AUTH_BRUTE'          : 'bold white on red',
        'ROOTKIT_DETECTED'    : 'bold white on red',
        'INTRUSION_DETECTED'  : 'bold white on red',
        'PRIVILEGE_ESC'       : 'bold white on red',
        'MALWARE_DETECTED'    : 'bold white on red',
        # HIGH
        'AUTH_FAIL'           : 'bold white on orange3',
        'AUTH_LOCKED'         : 'bold white on orange3',
        'SUDO_FAIL'           : 'bold white on orange3',
        'SU_ROOT'             : 'bold white on orange3',
        'SU_FAIL'             : 'bold white on orange3',
        'SSH_KEY_FAIL'        : 'bold white on orange3',
        'FIREWALL_BLOCK'      : 'bold white on orange3',
        'USER_CREATED'        : 'bold white on orange3',
        'USER_DELETED'        : 'bold white on orange3',
        'PASSWD_CHANGE'       : 'bold white on orange3',
        'CONFIG_CHANGE'       : 'bold white on orange3',
        # MEDIUM
        'INVALID_USER'        : 'bold black on yellow',
        'AUTH_DISCONNECT'     : 'bold black on yellow',
        'SUDO_EXEC'           : 'bold black on yellow',
        'SSH_TUNNEL'          : 'bold black on yellow',
        'PORT_SCAN'           : 'bold black on yellow',
        'SERVICE_FAIL'        : 'bold black on yellow',
        'KERNEL_ERROR'        : 'bold black on yellow',
        'PERM_DENIED'         : 'bold black on yellow',
        'USER_MODIFIED'       : 'bold black on yellow',
        # LOW
        'AUTH_SUCCESS'        : 'bold white on blue',
        'SESSION_OPEN'        : 'bold white on blue',
        'SESSION_CLOSE'       : 'bold white on blue',
        'SERVICE_START'       : 'bold white on blue',
        'SERVICE_STOP'        : 'bold white on blue',
        # INFO
        'CRON_EXEC'           : 'dim',
        'SYSTEM_REBOOT'       : 'dim',
        'PKG_INSTALL'         : 'dim',
        'CONN_REFUSED'        : 'dim',
    }

    for e in entries:
        style     = SEVERITY.get(e.event_type or '', 'white')
        event_str = f"[{style}] {e.event_type or 'N/A'} [/]"
        table.add_row(
            str(e.timestamp) if e.timestamp else "N/A",
            event_str,
            e.source_ip or "N/A",
            e.username  or "N/A",
            e.message[:55],
        )

    console.print(table)
    console.print(f"\n[dim]Total entrées parsées :[/] [bold white]{len(entries)}[/]")