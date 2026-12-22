"""Async TCP connect scanner with simple banner grabbing."""
import asyncio
import errno
import ipaddress
import re
import ssl
import time
from dataclasses import dataclass, asdict

from .services import guess, risk_note

HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8081, 8888, 9000, 9090, 9200, 5601}
TLS_PORTS = {443, 465, 636, 993, 995, 8443}


@dataclass
class PortResult:
    host: str
    port: int
    state: str          # open / closed / filtered
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0
    note: str = ""
    name: str = ""      # what the user typed, when it was not an address

    def to_dict(self):
        return asdict(self)


def clean(data):
    """Banners come from other machines. Without control characters they can not change your terminal."""
    text = data.decode("utf-8", errors="replace")
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:120]


def http_line(data):
    text = data.decode("latin-1", errors="replace")
    server = re.search(r"^server:\s*(.+?)\s*$", text, re.I | re.M)
    first = text.split("\r\n", 1)[0]
    return clean((first + (f", {server[1]}" if server else "")).encode("latin-1", "replace"))


async def _read(reader, timeout):
    try:
        return await asyncio.wait_for(reader.read(512), timeout)
    except (asyncio.TimeoutError, OSError):
        return b""


async def _grab_banner(reader, writer, host, port, timeout):
    # ssh, ftp, smtp and mysql speak first. Web servers wait for a question.
    data = b"" if port in HTTP_PORTS else await _read(reader, timeout)
    if data:
        return clean(data)
    try:
        writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        await writer.drain()
    except OSError:
        return ""
    data = await _read(reader, timeout)
    return http_line(data) if data.startswith(b"HTTP/") else clean(data)


async def _tls_banner(host, port, name, timeout):
    """TLS version and the web server behind it. The certificate is not checked, this is only a look."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=name or host), timeout + 1)
    except (asyncio.TimeoutError, OSError, ValueError):
        return ""
    version = writer.get_extra_info("ssl_object").version()
    banner = await _grab_banner(reader, writer, name or host, port, timeout)
    writer.close()
    return f"{version} {banner}".strip()


async def probe(host, port, timeout=1.0, banners=True, name=""):
    start = time.perf_counter()
    for attempt in range(20):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout)
            break
        except asyncio.TimeoutError:
            return PortResult(host, port, "filtered", name=name)
        except ConnectionRefusedError:
            return PortResult(host, port, "closed", name=name)
        except OSError as e:
            if e.errno not in (errno.EMFILE, errno.ENFILE):
                return PortResult(host, port, "filtered", name=name)
            await asyncio.sleep(0.1)  # out of file handles says nothing about the port, so wait and try again
            start = time.perf_counter()
    else:
        raise RuntimeError("too many open files, use a lower --concurrency")
    latency = (time.perf_counter() - start) * 1000
    banner = ""
    tls = False
    if banners and port in TLS_PORTS:
        banner = await _tls_banner(host, port, name, timeout)
        tls = bool(banner)
    if banners and not tls:
        banner = await _grab_banner(reader, writer, name or host, port, timeout)
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    service = guess(port, "" if tls else banner)
    return PortResult(host, port, "open", service, banner, round(latency, 1), risk_note(port, service), name)


def max_connections(wanted):
    """Every connection needs a file handle, and the system gives a program only so many."""
    try:
        import resource
    except ImportError:     # Windows
        return min(wanted, 500)
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return wanted if limit == resource.RLIM_INFINITY else max(1, min(wanted, (limit - 50) // 2))


async def scan(hosts, ports, concurrency=500, timeout=1.0, banners=True,
               on_result=None, names=None):
    results = []
    jobs = ((h, p) for p in ports for h in hosts)   # port by port, so one host does not get everything at once

    async def worker():
        for h, p in jobs:
            r = await probe(h, p, timeout, banners, (names or {}).get(h, ""))
            results.append(r)
            if on_result:
                on_result(r)

    count = max(1, min(max_connections(concurrency), len(hosts) * len(ports)))
    await asyncio.gather(*(worker() for _ in range(count)))
    results.sort(key=lambda r: (*_order(r.host), r.port))
    return results


def _order(host):
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
        return ip.version, int(ip), host
    except ValueError:
        return 9, 0, host
