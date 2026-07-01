"""
report.py - Generate JSON, CSV, HTML reports with auto browser open
"""
import os, webbrowser
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from utils import save_json, save_csv, ok, info

TDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

def build_data(domain, all_subs, resolved, live, dir_results, elapsed, wildcard):
    return {
        "domain": domain,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_subdomains": len(all_subs),
        "subdomains": sorted(all_subs),
        "resolved_ips": resolved,
        "live_hosts": live,
        "dir_results": dir_results,
        "elapsed_seconds": round(elapsed, 1),
        "takeover_count": sum(1 for h in live if h.get("takeover_risk")),
        "waf_count": sum(1 for h in live if h.get("waf")),
        "cdn_count": sum(1 for h in live if h.get("cdn")),
        "wildcard_status": "Detected" if wildcard else "Not Detected",
    }

def gen_json(data, path):
    save_json(data, path); ok(f"JSON  -> {path}")

def gen_csv(data, path):
    rows = [{
        "host": h["host"], "url": h["url"], "status": h["status_code"],
        "server": h["server"], "title": h["title"], "size": h["size"],
        "waf": ", ".join(h.get("waf",[])), "cdn": ", ".join(h.get("cdn",[])),
        "tech": ", ".join(h.get("technologies",[])),
        "takeover": h.get("takeover_risk") or "",
    } for h in data["live_hosts"]]
    if rows:
        save_csv(rows, path, list(rows[0].keys()))
        ok(f"CSV   -> {path}")

def gen_html(data, path, auto_open=True):
    env = Environment(loader=FileSystemLoader(TDIR))
    t   = env.get_template("report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(t.render(**data))
    ok(f"HTML  -> {path}")
    url = f"file://{os.path.abspath(path)}"
    info(f"Report URL: {url}")
    if auto_open:
        try: webbrowser.open(url); ok("Report opened in browser.")
        except: pass
    return url
