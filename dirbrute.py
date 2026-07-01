"""
dirbrute.py - Directory & path brute-force against live hosts
Checks common paths for exposed admin panels, config files, backups, APIs.
"""
import concurrent.futures
import os
from utils import SESSION, TIMEOUT, ok, warn, info, tqdm_bar
from colorama import Fore, Style

DIR_WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dirlist.txt")

INTERESTING_CODES = {200, 201, 301, 302, 307, 401, 403, 405, 500}
HIGH_VALUE_CODES  = {200, 201, 401, 403}  # especially interesting

def _check_path(base_url, path):
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    try:
        r = SESSION.get(url, timeout=TIMEOUT, allow_redirects=False, verify=False)
        if r.status_code in INTERESTING_CODES:
            return {
                "url": url,
                "path": path,
                "status": r.status_code,
                "size": len(r.content),
                "redirect": r.headers.get("Location",""),
            }
    except: pass
    return None

def run_dirbrute(targets, wordlist_path=None, threads=80, max_targets=5):
    """
    targets: list of URLs (top live hosts) OR list of dicts with a 'url' key
    Returns dict {base_url: [found_paths]}
    """
    import warnings, urllib3
    urllib3.disable_warnings()
    warnings.filterwarnings("ignore")

    wl_path = wordlist_path or DIR_WORDLIST_PATH
    try:
        with open(wl_path) as f:
            paths = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        warn(f"Dir wordlist not found: {wl_path}")
        return {}

    # Normalize targets: accept plain URLs (str) or host dicts from liveprobe
    if targets and isinstance(targets[0], dict):
        preferred = [t["url"] for t in targets[:max_targets] if t.get("status_code",0) in {200,301,302,403}]
        scan_targets = preferred if preferred else [t["url"] for t in targets[:max_targets]]
    else:
        scan_targets = list(targets[:max_targets])

    all_results = {}
    total = len(scan_targets) * len(paths)
    info(f"Dir brute-force: {len(scan_targets)} targets x {len(paths)} paths = {total} requests")

    for base in scan_targets:
        found = []
        info(f"Scanning: {base}")
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = [ex.submit(_check_path, base, p) for p in paths]
            for f in tqdm_bar(concurrent.futures.as_completed(futures),
                              total=len(futures), desc=f"  Dirs {base[-30:]}"):
                r = f.result()
                if r:
                    found.append(r)
                    color = Fore.GREEN if r["status"] in HIGH_VALUE_CODES else Fore.YELLOW
                    print(color + f"    [{r['status']}] {r['url']}  ({r['size']} bytes)" + Style.RESET_ALL)
        all_results[base] = found
        ok(f"Found {len(found)} interesting paths on {base}")

    return all_results
