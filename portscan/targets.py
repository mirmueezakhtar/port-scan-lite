"""Parse hosts and port specs given on the command line."""
import ipaddress
import socket

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 1723, 2049, 2375, 3000, 3306, 3389, 5000, 5432,
    5601, 5900, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300,
    11211, 27017,
]


def parse_ports(spec):
    """Turn '22,80,8000-8010' or 'top' into a sorted list of ports."""
    if spec in (None, "", "top"):
        return list(TOP_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = _port(lo), _port(hi)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(_port(part))
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def _port(text):
    if not text.strip().isdecimal():
        raise ValueError(f"'{text.strip()}' is not a port")
    if not 1 <= int(text) <= 65535:
        raise ValueError(f"port out of range: {int(text)}")
    return int(text)


def parse_hosts(spec, max_hosts=1024):
    """Accept a hostname, an IP, a CIDR (10.0.0.0/28) or a comma list."""
    hosts = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            if net.num_addresses > max_hosts:
                raise ValueError(f"{part} has {net.num_addresses} addresses; limit is {max_hosts}")
            hosts.extend(str(h) for h in (net.hosts() if net.num_addresses > 2 else net))
        else:
            hosts.append(part.strip("[]"))
        if len(hosts) > max_hosts:
            raise ValueError(f"more than {max_hosts} hosts")
    return list(dict.fromkeys(hosts))


def resolve(host):
    try:
        found = [a[4][0] for a in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
        return next((a for a in found if ":" not in a), found[0])   # IPv4 first
    except (OSError, UnicodeError, IndexError):
        return None
