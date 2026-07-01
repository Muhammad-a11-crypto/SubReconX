"""
utils.py - Shared session, retry, helpers for SubReconX
"""
import json, csv
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from colorama import Fore, Style

UA = "Mozilla/5.0 (SubReconX/3.0; Recon-Framework)"
TIMEOUT = 12

def get_session():
    s = requests.Session()
    retry = Retry(total=3, backoff_factor=0.4,
                  status_forcelist=[429,500,502,503,504],
                  allowed_methods=["GET"])
    a = HTTPAdapter(max_retries=retry, pool_connections=100, pool_maxsize=100)
    s.mount("https://", a); s.mount("http://", a)
    s.headers.update({"User-Agent": UA})
    return s

SESSION = get_session()

def info(m):  print(Fore.CYAN   + f"  [*] {m}" + Style.RESET_ALL)
def ok(m):    print(Fore.GREEN  + f"  [+] {m}" + Style.RESET_ALL)
def warn(m):  print(Fore.YELLOW + f"  [!] {m}" + Style.RESET_ALL)
def err(m):   print(Fore.RED    + f"  [-] {m}" + Style.RESET_ALL)
def bold(m):  print(Fore.WHITE  + Style.BRIGHT + f"  {m}" + Style.RESET_ALL)

def save_json(data, path):
    with open(path, "w") as f: json.dump(data, f, indent=2, default=str)

def save_csv(rows, path, fields):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)

def tqdm_bar(it, total=None, desc=""):
    try:
        from tqdm import tqdm
        return tqdm(it, total=total, desc=f"  {desc}",
                    ncols=85, bar_format="  {l_bar}{bar:25}{r_bar}")
    except ImportError:
        return it
