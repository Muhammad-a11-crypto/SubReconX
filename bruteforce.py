"""
bruteforce.py - Fast threaded subdomain brute-force with DNS resolution
"""
import socket, concurrent.futures
try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False
from utils import ok, tqdm_bar

def _resolve(host):
    try:
        if HAS_DNS:
            ans = dns.resolver.resolve(host, "A", lifetime=3)
            return [str(a) for a in ans]
        return [socket.gethostbyname(host)]
    except: return None

def run_bruteforce(domain, wordlist, threads=100):
    candidates = [f"{w}.{domain}" for w in wordlist if w.strip()]
    found = {}
    def worker(host):
        ips = _resolve(host)
        return (host, ips) if ips else None
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(worker, h) for h in candidates]
        for f in tqdm_bar(concurrent.futures.as_completed(futures),
                          total=len(futures), desc="Brute-forcing subdomains"):
            r = f.result()
            if r: found[r[0]] = r[1]
    ok(f"Brute-force: {len(found)} resolved out of {len(candidates)} attempts")
    return found
