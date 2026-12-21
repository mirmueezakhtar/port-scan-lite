# port-scan-lite

A small, fast TCP port and service scanner written in pure Python (asyncio). No dependencies.

Use it to check **your own** machines, home network, lab VMs or servers: which ports are open, what is running on them, and which ones are risky to leave exposed.

> Only scan hosts and networks you own or have written permission to test.

## Features

- Async connect scan: 1,000 ports on a LAN host in well under a second
- Host, IP, CIDR (`192.168.1.0/28`) or comma-separated targets
- Port lists, ranges (`1-1024`) or a built-in list of common ports
- Banner grabbing and service guessing (SSH, HTTP, FTP, Redis, MySQL, VNC …)
- Notes for risky open ports (Telnet, Docker API, Redis, MongoDB, RDP, SMB …)
- Table output, or save to JSON / CSV

## Install

```bash
git clone https://github.com/mirmueezakhtar/port-scan-lite.git
cd port-scan-lite
pip install .          # gives you the `portscan` command
```

Or run without installing: `python -m portscan ...`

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
192.168.1.10        80  open     http              0.9  HTTP/1.0 200 OK Server: nginx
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

## How it works

1. Targets are expanded (CIDR → host list) and resolved.
2. A TCP connection is opened to every host:port, limited by a semaphore.
3. Connected = **open**, refused = **closed**, timeout = **filtered**.
4. For open ports it reads up to 256 bytes (sends `HEAD /` to web ports) and guesses the service.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## License

MIT
