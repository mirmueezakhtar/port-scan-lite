import asyncio

import pytest

from portscan.cli import main
from portscan.report import changes, to_csv
from portscan.scanner import PortResult, probe, scan
from portscan.services import guess, risk_note
from portscan.targets import parse_hosts, parse_ports, resolve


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


def serve_and(handle, check):
    async def run():
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        async with server:
            return await check(server.sockets[0].getsockname()[1])
    return asyncio.run(run())


def test_web_server_on_an_unusual_port():
    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nDate: today\r\nServer: nginx/1.27\r\n\r\n")
        await writer.drain()
        writer.close()

    r = serve_and(handle, lambda port: probe("127.0.0.1", port, timeout=0.3))
    assert (r.service, r.banner) == ("http", "HTTP/1.1 200 OK, nginx/1.27")


def test_banner_can_not_control_the_terminal():
    async def handle(reader, writer):
        writer.write(b"\x1b[2J\x07hello\r\nworld")
        await writer.drain()
        writer.close()

    r = serve_and(handle, lambda port: probe("127.0.0.1", port, timeout=0.5))
    assert r.banner == "[2J hello world"


@pytest.mark.parametrize("spec", ["abc", "", "0", "1-70000", "22,x", ","])
def test_wrong_ports(spec):
    if spec == "":
        assert len(parse_ports(spec)) > 20
    else:
        with pytest.raises(ValueError):
            parse_ports(spec)


def test_hosts():
    assert parse_hosts("a.local, a.local,[::1]") == ["a.local", "::1"]
    with pytest.raises(ValueError):
        parse_hosts("10.0.0.0/8")
    assert resolve("127.0.0.1") == "127.0.0.1" and resolve("no such host") is None


def test_many_ports_do_not_run_out_of_file_handles(monkeypatch):
    import portscan.scanner as s
    results = asyncio.run(scan(["127.0.0.1"], range(20000, 23000), concurrency=5000, timeout=1, banners=False))
    assert len(results) == 3000 and [r.port for r in results] == list(range(20000, 23000))


def test_hosts_are_sorted_as_numbers(monkeypatch):
    import portscan.scanner as s

    async def fake(host, port, *a):
        return s.PortResult(host, port, "closed")

    monkeypatch.setattr(s, "probe", fake)
    r = asyncio.run(s.scan(["10.0.0.10", "10.0.0.9"], [2, 1]))
    assert [(x.host, x.port) for x in r] == [("10.0.0.9", 1), ("10.0.0.9", 2), ("10.0.0.10", 1), ("10.0.0.10", 2)]


def test_cli_saves_and_compares(tmp_path, capsys):
    out = tmp_path / "a.json"

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-x\r\n")
        writer.close()

    async def check(port):
        loop = asyncio.get_running_loop()
        first = await loop.run_in_executor(None, main, ["127.0.0.1", "-p", str(port), "-o", str(out)])
        same = await loop.run_in_executor(None, main, ["localhost", "-p", str(port), "--compare", str(out)])
        out.write_text("[]")
        new = await loop.run_in_executor(None, main, ["localhost", "-p", str(port), "--compare", str(out)])
        return port, first, same, new

    port, *codes = serve_and(handle, check)
    assert codes == [0, 0, 1]
    text = capsys.readouterr().out
    assert f"+ 127.0.0.1:{port} ssh" in text and "localhost (127.0.0.1)" in text


def test_changes_only_look_at_scanned_ports():
    r = [PortResult("h", 1, "open"), PortResult("h", 2, "closed")]
    opened, gone = changes({("h", 2): "x", ("h", 99): "y"}, r)
    assert [o.port for o in opened] == [1] and gone == [("h", 2, "x")]


def test_wrong_options(capsys):
    assert main(["127.0.0.1", "-o", "x.txt"]) == 2
    assert main(["127.0.0.1", "-t", "0"]) == 2
    assert main(["127.0.0.1", "--compare", "missing.json"]) == 2


def test_csv_is_safe_for_excel():
    text = to_csv([PortResult("h", 1, "open", banner="=1+1")])
    assert "'=1+1" in text


def test_risk_note_only_for_the_usual_service():
    assert risk_note(6379, "redis") and risk_note(2375, "docker")
    assert risk_note(6379, "http") == ""
