# port-scan-lite

![tests](https://github.com/mirmueezakhtar/port-scan-lite/actions/workflows/tests.yml/badge.svg)

A small, fast TCP port and service scanner written in pure Python (asyncio). No dependencies.

Use it to check **your own** machines, home network, lab VMs or servers: which ports are open, what is running on them, and which ones are risky to leave exposed.

> Only scan hosts and networks you own or have written permission to test.

## Features

- Async connect scan: all 65,535 ports of the own machine in about 4 seconds
- Host name, IPv4, IPv6, CIDR (`192.168.1.0/28`) or comma-separated targets
- Port lists, ranges (`1-1024`) or a built-in list of common ports
- Banner grabbing and service guessing (SSH, HTTP, FTP, MySQL, VNC ...), also for web servers on unusual ports and behind TLS
- Notes for risky open ports (Telnet, Docker API, Redis, MongoDB, RDP, SMB ...)
- Compare with an earlier scan to see which ports opened or closed
- Table output, or save to JSON / CSV

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/port-scan-lite
```

This gives you the `portscan` command. From a copy of the repo, `python -m portscan ...` works without installing.

## Usage

```bash
portscan 192.168.1.10                     # common ports
portscan 192.168.1.10 -p 1-1024           # range
portscan 192.168.1.0/28 -p 22,80,443      # small subnet
portscan myserver.local -p top -o scan.json
portscan 10.0.0.5 -p 1-65535 -c 1000 -t 0.5 --no-banners
```

Example output:

```
HOST              PORT  STATE    SERVICE            MS  BANNER / NOTE
192.168.1.10        22  open     ssh               1.2  SSH-2.0-OpenSSH_9.6p1
192.168.1.10        80  open     http              0.9  HTTP/1.1 200 OK, nginx
192.168.1.10      6379  open     redis             0.8  ! Redis often has no password

Scanned 41 ports in 1.04s: 3 open, 1 worth a closer look.
```

| Option | Meaning |
|---|---|
| `-p, --ports` | `top` (default), `22,80`, `1-1024` |
| `-c, --concurrency` | parallel connections (default 500) |
| `-t, --timeout` | seconds per connection (default 1.0) |
| `--no-banners` | skip reading banners (faster) |
| `--all` | also list closed / filtered ports |
| `-o, --output` | save as `.json` or `.csv` |
| `--compare` | earlier `.json` result, shows what changed, exit code 1 if a port opened |

## Watch your own server

Save a scan once, then compare every night. The exit code is 1 when a new port is open, so cron or CI can tell you:

```bash
portscan myserver.example -p 1-65535 --no-banners -o before.json
portscan myserver.example -p 1-65535 --no-banners --compare before.json
```

## How it works

1. Targets are expanded (a CIDR becomes a list of hosts) and resolved.
2. A TCP connection is opened to every host:port, by a fixed number of workers. The number is lowered when the system does not allow so many open files, otherwise open ports would be reported as filtered.
3. Connected = **open**, refused = **closed**, timeout = **filtered**.
4. For open ports it waits for a greeting. If nothing comes it asks like a browser (`HEAD /`). The answer, or else the port number, gives the service name.

## Limitations

- Only TCP. No UDP, no operating system detection.
- A full connection is made to every port, so the scan shows up in the logs of the server.
- "filtered" means no answer in time. On slow connections raise `--timeout`.
- The notes come from the port number and are hints, not a check for vulnerabilities. For real audits use [Nmap](https://nmap.org).

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
