"""Async TCP connect scanner with simple banner grabbing."""
import asyncio
import time
from dataclasses import dataclass, asdict

from .services import guess, risk_note

HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8081, 8888, 9000, 9090, 9200, 5601}


@dataclass
class PortResult:
    host: str
    port: int
    state: str          # open / closed / filtered
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0
    note: str = ""

    def to_dict(self):
        return asdict(self)


async def _grab_banner(reader, writer, port, timeout):
    try:
        if port in HTTP_PORTS:
            writer.write(HTTP_PROBE)
            await writer.drain()
        data = await asyncio.wait_for(reader.read(256), timeout)
        text = data.decode("latin-1", errors="replace")
        return " ".join(text.split())[:120]
    except (asyncio.TimeoutError, OSError):
        return ""


async def probe(host, port, timeout=1.0, banners=True):
    start = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout)
    except asyncio.TimeoutError:
        return PortResult(host, port, "filtered")
    except ConnectionRefusedError:
        return PortResult(host, port, "closed")
    except OSError:
        return PortResult(host, port, "filtered")
    latency = (time.perf_counter() - start) * 1000
    banner = await _grab_banner(reader, writer, port, timeout) if banners else ""
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return PortResult(host, port, "open", guess(port, banner), banner,
                      round(latency, 1), risk_note(port))


async def scan(hosts, ports, concurrency=500, timeout=1.0, banners=True,
               on_result=None):
    sem = asyncio.Semaphore(concurrency)
    results = []

    async def worker(h, p):
        async with sem:
            r = await probe(h, p, timeout, banners)
            results.append(r)
            if on_result:
                on_result(r)

    await asyncio.gather(*(worker(h, p) for h in hosts for p in ports))
    results.sort(key=lambda r: (r.host, r.port))
    return results
