"""Print or save scan results."""
import csv
import io
import json


def label(r):
    return f"{r.name} ({r.host})" if r.name else r.host


def table(results, show_closed=False):
    rows = [r for r in results if show_closed or r.state == "open"]
    if not rows:
        return "No open ports found."
    wide = max(16, *(len(label(r)) for r in rows))
    out = [f"{'HOST':<{wide}} {'PORT':>5}  {'STATE':<8} {'SERVICE':<14} {'MS':>6}  BANNER / NOTE"]
    for r in rows:
        extra = r.banner or ""
        if r.note:
            extra = (extra + "  ! " + r.note).strip()
        out.append(f"{label(r):<{wide}} {r.port:>5}  {r.state:<8} {r.service:<14} {r.latency_ms:>6}  {extra[:70]}")
    return "\n".join(out)


def to_json(results):
    return json.dumps([r.to_dict() for r in results], indent=2)


def to_csv(results):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["host", "name", "port", "state", "service", "banner", "latency_ms", "note"])
    w.writeheader()
    for r in results:
        row = r.to_dict()
        if row["banner"][:1] in "=+-@" and row["banner"]:
            row["banner"] = "'" + row["banner"]    # must not run as a formula in Excel
        w.writerow(row)
    return buf.getvalue()


def summary(results, seconds):
    open_ = sum(1 for r in results if r.state == "open")
    risky = sum(1 for r in results if r.state == "open" and r.note)
    return f"Scanned {len(results)} ports in {seconds:.2f}s: {open_} open, {risky} worth a closer look."


def load_open(path):
    """{(host, port): service} of an earlier scan that was saved as JSON."""
    with open(path, encoding="utf-8") as f:
        return {(r["host"], r["port"]): r.get("service", "") for r in json.load(f) if r["state"] == "open"}


def changes(old, results):
    """Ports that opened or closed since the earlier scan. Only ports of this scan are compared."""
    now = {(r.host, r.port): r for r in results}
    opened = [r for key, r in now.items() if r.state == "open" and key not in old]
    gone = [(*key, service) for key, service in old.items() if key in now and now[key].state != "open"]
    return opened, gone
