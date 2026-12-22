"""Guess the service on an open port from its number and banner."""

COMMON = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
    2375: "docker", 3000: "http-dev", 3306: "mysql", 3389: "rdp",
    5000: "http-dev", 5432: "postgres", 5601: "kibana", 5900: "vnc",
    6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}

BANNER_HINTS = [
    ("SSH-", "ssh"),
    ("HTTP/", "http"),
    ("220 ", "ftp/smtp"),
    ("+OK", "pop3"),
    ("* OK", "imap"),
    ("-ERR", "redis"),
    ("mysql", "mysql"),
    ("RFB ", "vnc"),
]

# Ports that are risky when reachable from outside.
RISKY = {23: "telnet sends passwords in clear text",
         2375: "Docker API without TLS gives root on the host",
         6379: "Redis often has no password",
         9200: "Elasticsearch often has no auth",
         11211: "memcached can be abused for DDoS amplification",
         27017: "MongoDB often has no auth",
         3389: "RDP is a common brute-force target",
         445: "SMB should not face the internet",
         5900: "VNC is often weakly protected"}


def guess(port, banner=""):
    b = (banner or "").strip()
    for prefix, name in BANNER_HINTS:
        if b.startswith(prefix) or prefix.lower() in b.lower()[:40]:
            return name
    return COMMON.get(port, "unknown")


def risk_note(port, service="unknown"):
    if service not in ("unknown", COMMON.get(port)):
        return ""   # the banner says that something else runs here
    return RISKY.get(port, "")
