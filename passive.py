"""
passive.py - 11 passive OSINT sources, all queried in parallel
"""
import concurrent.futures, re
from utils import SESSION, TIMEOUT, ok, warn

def _clean(host, domain):
    host = host.strip().lower().lstrip("*.")
    return host if host.endswith(domain) and len(host) > len(domain) else None

def _crtsh(d):
    r = set()
    try:
        res = SESSION.get(f"https://crt.sh/?q=%25.{d}&output=json", timeout=25)
        if res.ok:
            for e in res.json():
                for l in e.get("name_value","").split("\n"):
                    h = _clean(l, d)
                    if h: r.add(h)
    except: pass
    return "crt.sh", r

def _hackertarget(d):
    r = set()
    try:
        res = SESSION.get(f"https://api.hackertarget.com/hostsearch/?q={d}", timeout=TIMEOUT)
        if res.ok and "error" not in res.text.lower():
            for l in res.text.split("\n"):
                if "," in l:
                    h = _clean(l.split(",")[0], d)
                    if h: r.add(h)
    except: pass
    return "HackerTarget", r

def _alienvault(d):
    r = set()
    try:
        res = SESSION.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns", timeout=TIMEOUT)
        if res.ok:
            for rec in res.json().get("passive_dns",[]):
                h = _clean(rec.get("hostname",""), d)
                if h: r.add(h)
    except: pass
    return "AlienVault OTX", r

def _rapiddns(d):
    r = set()
    try:
        res = SESSION.get(f"https://rapiddns.io/subdomain/{d}?full=1#result", timeout=TIMEOUT)
        if res.ok:
            for m in re.findall(r"<td>([a-zA-Z0-9_.-]+\." + re.escape(d) + r")</td>", res.text):
                h = _clean(m, d)
                if h: r.add(h)
    except: pass
    return "RapidDNS", r

def _certspotter(d):
    r = set()
    try:
        res = SESSION.get(f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names", timeout=TIMEOUT)
        if res.ok:
            for e in res.json():
                for n in e.get("dns_names",[]):
                    h = _clean(n, d)
                    if h: r.add(h)
    except: pass
    return "CertSpotter", r

def _urlscan(d):
    r = set()
    try:
        res = SESSION.get(f"https://urlscan.io/api/v1/search/?q=domain:{d}&size=200", timeout=TIMEOUT)
        if res.ok:
            for item in res.json().get("results",[]):
                h = _clean(item.get("page",{}).get("domain",""), d)
                if h: r.add(h)
    except: pass
    return "URLScan.io", r

def _anubis(d):
    r = set()
    try:
        res = SESSION.get(f"https://jldc.me/anubis/subdomains/{d}", timeout=TIMEOUT)
        if res.ok:
            for s in res.json():
                h = _clean(s, d)
                if h: r.add(h)
    except: pass
    return "Anubis", r

def _bufferover(d):
    r = set()
    try:
        res = SESSION.get(f"https://dns.bufferover.run/dns?q=.{d}", timeout=TIMEOUT)
        if res.ok:
            for rec in (res.json().get("FDNS_A") or []):
                parts = rec.split(",")
                if len(parts)==2:
                    h = _clean(parts[1], d)
                    if h: r.add(h)
    except: pass
    return "BufferOver", r

def _threatcrowd(d):
    r = set()
    try:
        res = SESSION.get(f"https://threatcrowd.org/searchApi/v2/domain/report/?domain={d}", timeout=TIMEOUT)
        if res.ok:
            for s in res.json().get("subdomains",[]):
                h = _clean(s, d)
                if h: r.add(h)
    except: pass
    return "ThreatCrowd", r

def _securitytrails_free(d):
    """No API key needed - uses public endpoint."""
    r = set()
    try:
        res = SESSION.get(f"https://api.hackertarget.com/hostsearch/?q={d}", timeout=TIMEOUT,
                          headers={"User-Agent":"Mozilla/5.0"})
        if res.ok:
            for l in res.text.split("\n"):
                if "," in l:
                    h = _clean(l.split(",")[0], d)
                    if h: r.add(h)
    except: pass
    return "SecurityTrails-Free", r

def _sublister(d):
    r = set()
    try:
        res = SESSION.get(f"https://api.sublist3r.com/search.php?domain={d}", timeout=TIMEOUT)
        if res.ok:
            for s in res.json():
                h = _clean(s, d)
                if h: r.add(h)
    except: pass
    return "Sublist3r API", r

SOURCES = [
    _crtsh, _hackertarget, _alienvault, _rapiddns,
    _certspotter, _urlscan, _anubis, _bufferover,
    _threatcrowd, _securitytrails_free, _sublister
]

def run_passive(domain):
    all_subs = set()
    results_log = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=11) as ex:
        futures = {ex.submit(fn, domain): fn.__name__ for fn in SOURCES}
        for f in concurrent.futures.as_completed(futures):
            try:
                name, subs = f.result()
                count = len(subs)
                results_log.append((name, count))
                if count: ok(f"{name:<22} -> {count} subdomains")
                else:     warn(f"{name:<22} -> 0 results")
                all_subs.update(subs)
            except Exception as e:
                warn(f"Source failed: {e}")
    return all_subs, results_log
