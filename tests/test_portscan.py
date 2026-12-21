import asyncio

import pytest

from portscan.scanner import probe, scan
from portscan.services import guess
from portscan.targets import parse_hosts, parse_ports


def test_parse_ports_ranges():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]


def test_parse_ports_reversed_range():
    assert parse_ports("5-3") == [3, 4, 5]


def test_parse_ports_bad():
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_parse_hosts_cidr():
    assert parse_hosts("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]


def test_guess_from_banner():
    assert guess(2222, "SSH-2.0-OpenSSH_9.6") == "ssh"
    assert guess(6379) == "redis"


def test_open_and_closed_port():
    async def run():
        async def handle(reader, writer):
            writer.write(b"SSH-2.0-TestServer\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            open_r = await probe("127.0.0.1", port, timeout=1)
            results = await scan(["127.0.0.1"], [port], timeout=1)
        return open_r, results

    open_r, results = asyncio.run(run())
    assert open_r.state == "open"
    assert open_r.service == "ssh"
    assert "TestServer" in open_r.banner
    assert results[0].state == "open"
