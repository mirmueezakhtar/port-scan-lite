"""Print or save scan results."""
import csv
import io
import json


def table(results, show_closed=False):
    rows = [r for r in results if show_closed or r.state == "open"]
    if not rows:
        return "No open ports found."
    out = [f"{'HOST':<16} {'PORT':>5}  {'STATE':<8} {'SERVICE':<14} {'MS':>6}  BANNER / NOTE"]
    for r in rows:
        extra = r.banner or ""
        if r.note:
            extra = (extra + "  ! " + r.note).strip()
        out.append(f"{r.host:<16} {r.port:>5}  {r.state:<8} {r.service:<14} {r.latency_ms:>6}  {extra[:70]}")
    return "\n".join(out)


def to_json(results):
    return json.dumps([r.to_dict() for r in results], indent=2)


def to_csv(results):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["host", "port", "state", "service", "banner", "latency_ms", "note"])
    w.writeheader()
    for r in results:
        w.writerow(r.to_dict())
    return buf.getvalue()


def summary(results, seconds):
    open_ = sum(1 for r in results if r.state == "open")
    risky = sum(1 for r in results if r.state == "open" and r.note)
    return f"Scanned {len(results)} ports in {seconds:.2f}s: {open_} open, {risky} worth a closer look."
