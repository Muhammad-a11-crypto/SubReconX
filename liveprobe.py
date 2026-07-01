"""
liveprobe.py - Fast threaded live HTTP/HTTPS probing with full fingerprinting
"""
import re, concurrent.futures, warnings
import urllib3
urllib3.disable_warnings()
warnings.filterwarnings("ignore")

from utils import SESSION, TIMEOUT, ok, tqdm_bar
from waf import detect_waf
from cdn import detect_cdn
from techdetect import detect_tech
from takeover import check_takeover
from colorama import Fore, Style

def _probe(host):
    for scheme in ("https","http"):
        url = f"{scheme}://{host}"
        try:
            r = SESSION.get(url, timeout=TIMEOUT, allow_redirects=True, verify=False)
            tm = re.search(r"<title>(.*?)</title>", r.text, re.I|re.S)
            title = tm.group(1).strip()[:70] if tm else ""
            ck = "; ".join(f"{c.name}={c.value}" for c in r.cookies)
            waf  = detect_waf(r.headers, ck, r.text)
            cdn  = detect_cdn(r.headers)
            tech = detect_tech(r.headers, r.text, ck)
            tkv  = check_takeover(r.text)
            return {
                "host": host, "url": url,
                "status_code": r.status_code,
                "server": r.headers.get("Server","unknown")[:40],
                "title": title,
                "size": len(r.content),
                "waf": waf, "cdn": cdn,
                "technologies": tech,
                "takeover_risk": tkv,
            }
        except: continue
    return None

def run_liveprobe(hosts, threads=80):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(_probe, h) for h in hosts]
        for f in tqdm_bar(concurrent.futures.as_completed(futures),
                          total=len(futures), desc="Live probing hosts  "):
            r = f.result()
            if r:
                results.append(r)
                sc  = r["status_code"]
                clr = Fore.GREEN if sc<300 else (Fore.YELLOW if sc<400 else Fore.RED)
                tkv = f"  {Fore.RED}[TAKEOVER RISK: {r['takeover_risk']}]{Style.RESET_ALL}" if r["takeover_risk"] else ""
                print(clr + f"    [{sc}] {r['url']:<50} {r['title'][:35]}{Style.RESET_ALL}{tkv}")
    return results
