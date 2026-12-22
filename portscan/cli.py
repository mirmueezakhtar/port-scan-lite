"""Command line entry point: python -m portscan <target> [options]."""
import argparse
import asyncio
import sys
import time

from . import __version__
from .report import changes, load_open, summary, table, to_csv, to_json
from .scanner import scan
from .targets import parse_hosts, parse_ports, resolve

WARNING = "Only scan hosts and networks you own or have written permission to test."


def build_parser():
    p = argparse.ArgumentParser(prog="portscan", description="Fast async TCP port and service scanner.",
                                epilog=WARNING)
    p.add_argument("target", help="host, IP, CIDR (192.168.1.0/28) or comma list")
    p.add_argument("-p", "--ports", default="top", help="e.g. 22,80,443 or 1-1024 or 'top' (default)")
    p.add_argument("-c", "--concurrency", type=int, default=500)
    p.add_argument("-t", "--timeout", type=float, default=1.0, help="seconds per connection")
    p.add_argument("--no-banners", action="store_true", help="do not read service banners")
    p.add_argument("--all", action="store_true", help="also show closed/filtered ports")
    p.add_argument("-o", "--output", help="save results to .json or .csv")
    p.add_argument("--compare", metavar="FILE", help="earlier .json result, show what changed, exit 1 if a port opened")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        hosts = parse_hosts(args.target)
        old = load_open(args.compare) if args.compare else None
        if args.timeout <= 0 or args.concurrency < 1:
            raise ValueError("timeout and concurrency must be more than 0")
        if args.output and not args.output.endswith((".json", ".csv")):
            raise ValueError("--output must end with .json or .csv")
    except (ValueError, KeyError, TypeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    resolved, names = [], {}
    for h in hosts:
        ip = resolve(h)
        if ip is None:
            print(f"warning: cannot resolve {h}", file=sys.stderr)
        else:
            if ip not in resolved:
                resolved.append(ip)
            if ip != h:
                names[ip] = h
    if not resolved:
        return 1
    print(f"Scanning {len(resolved)} host(s), {len(ports)} port(s) each. {WARNING}\n", file=sys.stderr)
    t0 = time.perf_counter()
    try:
        results = asyncio.run(scan(resolved, ports, args.concurrency, args.timeout, not args.no_banners, names=names))
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    elapsed = time.perf_counter() - t0
    print(table(results, args.all))
    print("\n" + summary(results, elapsed))
    if args.output:
        data = to_csv(results) if args.output.endswith(".csv") else to_json(results)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(data)
        print(f"Saved to {args.output}")
    if old is not None:
        opened, gone = changes(old, results)
        print(f"\nSince {args.compare}: {len(opened)} opened, {len(gone)} closed")
        for r in opened:
            print(f"  + {r.host}:{r.port} {r.service}")
        for host, port, service in gone:
            print(f"  - {host}:{port} {service}")
        return 1 if opened else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
