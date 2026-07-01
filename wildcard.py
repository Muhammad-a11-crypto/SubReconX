"""
wildcard.py - Wildcard DNS detection and false-positive filtering
"""
import random, string, socket
try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False
from utils import ok, warn

def _rand(n=12):
    return "".join(random.choices(string.ascii_lowercase, k=n))

def _resolve(host):
    try:
        if HAS_DNS:
            ans = dns.resolver.resolve(host, "A", lifetime=4)
            return sorted([str(a) for a in ans])
        return [socket.gethostbyname(host)]
    except: return None

def detect_wildcard(domain, tries=3):
    ip_sets = []
    for _ in range(tries):
        ips = _resolve(f"{_rand()}.{domain}")
        if ips: ip_sets.append(frozenset(ips))
    if len(ip_sets) >= 2 and len(set(ip_sets)) == 1:
        wips = set(ip_sets[0])
        warn(f"Wildcard DNS detected! -> {', '.join(wips)}")
        warn("False-positive results will be filtered automatically.")
        return True, wips
    ok("No wildcard DNS detected - brute-force results are reliable.")
    return False, set()

def filter_wildcards(resolved, wips):
    if not wips: return resolved
    clean = {h: ips for h, ips in resolved.items() if set(ips) != wips}
    removed = len(resolved) - len(clean)
    if removed: warn(f"Removed {removed} wildcard false-positives.")
    return clean
