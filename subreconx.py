#!/usr/bin/env python3
"""
SubReconX - Multi-Source Subdomain Enumeration & Attack-Surface Recon Framework
================================================================================
Passive OSINT (11 sources) + DNS brute-force + wildcard filtering + live probing
+ WAF / CDN / technology fingerprinting + subdomain takeover checks + directory
brute-force, with JSON / CSV / dark "red-team" HTML reporting.

Run `subreconx -h` for full usage, or see README.md.

NOTE: For authorized security testing / bug-bounty use only. Always confirm
you have explicit permission to scan the target before running any scan.
"""
import os, sys, time, argparse
from colorama import Fore, Style, init
init(autoreset=True)

from banner   import show_banner, section_header, print_table
from utils    import info, ok, warn, err, bold
from passive  import run_passive
from wildcard import detect_wildcard, filter_wildcards
from bruteforce import run_bruteforce
from liveprobe  import run_liveprobe
from waf        import detect_waf
from cdn        import detect_cdn
from techdetect import detect_tech
from takeover   import check_takeover
from report     import build_data, gen_json, gen_csv, gen_html

R = Fore.RED + Style.BRIGHT
G = Fore.GREEN + Style.BRIGHT
Y = Fore.YELLOW + Style.BRIGHT
C = Fore.CYAN + Style.BRIGHT
W = Fore.WHITE + Style.BRIGHT
M = Fore.MAGENTA + Style.BRIGHT
RS = Style.RESET_ALL

WLIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlist.txt")
DLIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dirlist.txt")


def load_list(path):
    with open(path) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


# ────────────────────────────────────────────────────────────────────────────
# Print helpers
# ────────────────────────────────────────────────────────────────────────────

def print_subdomain_section(all_subs, resolved):
    rows = []
    for sub in sorted(all_subs):
        ips = resolved.get(sub, [])
        rows.append((sub, ", ".join(ips[:3]) or "—"))
    print_table(
        ["#  Subdomain", "Resolved IPs"],
        [(f"{i+1:<3} {r[0]}", r[1]) for i, r in enumerate(rows)],
        col_colors=[G, C]
    )


def print_live_section(live):
    rows = []
    for h in live:
        sc = h["status_code"]
        sc_color = G if sc < 300 else (Y if sc < 400 else R)
        rows.append((
            h["host"], f"{sc}", h.get("server","")[:20], h.get("title","")[:35],
            ", ".join(h.get("waf",[])) or "—", ", ".join(h.get("cdn",[])) or "—",
        ))
    print_table(["Host", "Status", "Server", "Title", "WAF", "CDN"], rows,
                col_colors=[G, Y, C, W, R, M])


def print_fingerprint_section(live):
    print(W + "\n  " + "-"*65)
    print(C + "  <<  WAF Detection Results  >>")
    print(W + "  " + "-"*65)
    waf_rows = [(h["host"], ", ".join(h["waf"])) for h in live if h.get("waf")]
    if waf_rows: print_table(["Host", "WAF Detected"], waf_rows, col_colors=[G, R])
    else: warn("No WAF signatures detected on any host.")

    print(W + "\n  " + "-"*65)
    print(C + "  <<  CDN Detection Results  >>")
    print(W + "  " + "-"*65)
    cdn_rows = [(h["host"], ", ".join(h["cdn"])) for h in live if h.get("cdn")]
    if cdn_rows: print_table(["Host", "CDN Detected"], cdn_rows, col_colors=[G, M])
    else: warn("No CDN detected.")

    print(W + "\n  " + "-"*65)
    print(C + "  <<  Technology Fingerprint Results  >>")
    print(W + "  " + "-"*65)
    tech_rows = [(h["host"], ", ".join(h["technologies"])) for h in live if h.get("technologies")]
    if tech_rows: print_table(["Host", "Technologies"], tech_rows, col_colors=[G, Y])
    else: warn("No specific technologies fingerprinted.")

    print(W + "\n  " + "-"*65)
    print(C + "  <<  Subdomain Takeover Risks  >>")
    print(W + "  " + "-"*65)
    tkv_rows = [(h["host"], h["takeover_risk"]) for h in live if h.get("takeover_risk")]
    if tkv_rows: print_table(["Host", "Possible Takeover Platform"], tkv_rows, col_colors=[R, Y])
    else: ok("No subdomain takeover risks detected.")


def print_dir_section(dir_results):
    for base_url, paths in dir_results.items():
        print(C + f"\n  Target: {base_url}")
        if paths:
            print_table(["Status", "Path", "Size (bytes)"],
                        [(p["status"], p["path"], p["size"]) for p in paths],
                        col_colors=[G, Y, C])
        else:
            warn("No interesting paths found.")


def print_summary(domain, all_subs, live, elapsed, report_url):
    print()
    print(W + "  " + "+" + "="*63 + "+")
    print(G + "  |" + " " * 21 + "SCAN COMPLETE" + " "*29 + "|")
    print(W + "  +" + "="*63 + "+")
    lines = [
        ("Target Domain",    domain),
        ("Total Subdomains", str(len(all_subs))),
        ("Live Hosts",       str(len(live))),
        ("WAF Protected",    str(sum(1 for h in live if h.get("waf")))),
        ("CDN Detected",     str(sum(1 for h in live if h.get("cdn")))),
        ("Takeover Risks",   str(sum(1 for h in live if h.get("takeover_risk")))),
        ("Time Elapsed",     f"{elapsed:.1f}s"),
        ("HTML Report",      report_url[:55]),
    ]
    for k, v in lines:
        print(W + f"  |  {C}{k:<22}{W}{v:<39}|")
    print(W + "  +" + "="*63 + "+")
    print(Y + "  |  Created by : Muhammad Zubair & Menahil Munir" + " "*15 + "|")
    print(W + "  +" + "="*63 + "+\n")


# ────────────────────────────────────────────────────────────────────────────
# Standalone single-module commands
# (each does a lightweight live probe of the domain itself, then reports
#  just that module's findings — useful for quick, targeted checks)
# ────────────────────────────────────────────────────────────────────────────

def _quick_probe(domain):
    """Probe the bare domain once, for standalone module commands."""
    info(f"Probing {domain} ...")
    live = run_liveprobe([domain], threads=10)
    if not live:
        err(f"Could not reach {domain} over HTTP/HTTPS.")
        return None
    return live[0]


def cmd_waf_only(domain):
    section_header(1, 1, "WAF DETECTION")
    h = _quick_probe(domain)
    if not h: return
    if h["waf"]:
        ok(f"WAF detected on {domain}: {', '.join(h['waf'])}")
        print_table(["Host", "WAF Detected"], [(h["host"], ", ".join(h["waf"]))], col_colors=[G, R])
    else:
        warn(f"No WAF signature detected on {domain}.")


def cmd_cdn_only(domain):
    section_header(1, 1, "CDN DETECTION")
    h = _quick_probe(domain)
    if not h: return
    if h["cdn"]:
        ok(f"CDN detected on {domain}: {', '.join(h['cdn'])}")
        print_table(["Host", "CDN Detected"], [(h["host"], ", ".join(h["cdn"]))], col_colors=[G, M])
    else:
        warn(f"No CDN detected on {domain}.")


def cmd_tech_only(domain):
    section_header(1, 1, "TECHNOLOGY FINGERPRINT")
    h = _quick_probe(domain)
    if not h: return
    if h["technologies"]:
        ok(f"Technologies on {domain}: {', '.join(h['technologies'])}")
        print_table(["Host", "Technologies"], [(h["host"], ", ".join(h["technologies"]))], col_colors=[G, Y])
    else:
        warn(f"No technologies fingerprinted on {domain}.")


def cmd_takeover_only(domain):
    section_header(1, 1, "SUBDOMAIN TAKEOVER CHECK")
    h = _quick_probe(domain)
    if not h: return
    if h["takeover_risk"]:
        err(f"POSSIBLE TAKEOVER on {domain}: {h['takeover_risk']}")
        print_table(["Host", "Platform"], [(h["host"], h["takeover_risk"])], col_colors=[R, Y])
    else:
        ok(f"No takeover fingerprint matched on {domain}.")


def cmd_wildcard_only(domain):
    section_header(1, 1, "WILDCARD DNS DETECTION")
    detect_wildcard(domain)


def cmd_dirscan_only(domain, dirlist, threads):
    section_header(1, 1, "DIRECTORY / PATH BRUTE-FORCE")
    from dirbrute import run_dirbrute
    targets = [f"https://{domain}"]
    dir_res = run_dirbrute(targets, wordlist_path=dirlist, threads=threads, max_targets=1)
    print()
    print_dir_section(dir_res)


# ────────────────────────────────────────────────────────────────────────────
# Main
# ────────────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        prog="subreconx",
        description="SubReconX - Attack-Surface Recon Framework (subdomain enum, live probe, "
                     "WAF/CDN/tech fingerprint, takeover check, dir brute-force, reporting).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Full one-shot recon (everything, no false positives filtered):
      subreconx -d target.com --all

  Full recon + directory brute-force:
      subreconx -d target.com --all --dirbrute

  Passive OSINT only (11 sources):
      subreconx -d target.com --passive-only

  Active DNS brute-force only:
      subreconx -d target.com --brute-only

  Standalone WAF check:
      subreconx -d target.com --waf

  Standalone CDN check:
      subreconx -d target.com --cdn

  Standalone technology fingerprint:
      subreconx -d target.com --tech

  Standalone subdomain-takeover check:
      subreconx -d target.com --takeover

  Standalone wildcard DNS check:
      subreconx -d target.com --wildcard

  Standalone directory/path brute-force:
      subreconx -d target.com --dirscan

  Full scan without opening the browser, custom threads & wordlist:
      subreconx -d target.com --all -t 150 -w mylist.txt --no-open
"""
    )
    ap.add_argument("-d","--domain",   required=True, help="Target domain (must be authorized for testing)")
    ap.add_argument("-w","--wordlist", default=WLIST,  help="Subdomain wordlist")
    ap.add_argument("-W","--dirlist",  default=DLIST,  help="Directory wordlist")
    ap.add_argument("-o","--output",   default="reports/subreconx_report", help="Output file prefix")
    ap.add_argument("-t","--threads",  type=int, default=100, help="Thread count (default: 100)")

    ap.add_argument("--all",           action="store_true", help="Run full pipeline (recommended, single command)")
    ap.add_argument("--passive-only",  action="store_true", help="Only passive OSINT enumeration")
    ap.add_argument("--brute-only",    action="store_true", help="Only active DNS brute-force")
    ap.add_argument("--dirbrute",      action="store_true", help="Enable directory brute-force inside --all pipeline")
    ap.add_argument("--no-live",       action="store_true", help="Skip live HTTP/HTTPS probing")
    ap.add_argument("--no-wildcard",   action="store_true", help="Skip wildcard DNS pre-check")
    ap.add_argument("--no-open",       action="store_true", help="Don't auto-open the HTML report")

    # Standalone single-module commands
    ap.add_argument("--waf",          action="store_true", help="[standalone] WAF detection only")
    ap.add_argument("--cdn",          action="store_true", help="[standalone] CDN detection only")
    ap.add_argument("--tech",         action="store_true", help="[standalone] Technology fingerprint only")
    ap.add_argument("--takeover",     action="store_true", help="[standalone] Subdomain takeover check only")
    ap.add_argument("--wildcard",     action="store_true", help="[standalone] Wildcard DNS check only")
    ap.add_argument("--dirscan",      action="store_true", help="[standalone] Directory/path brute-force only")

    args = ap.parse_args()

    show_banner()
    domain = args.domain.strip().lower()

    # ── Standalone single-module commands short-circuit here ──────────
    standalone = {
        args.waf:      lambda: cmd_waf_only(domain),
        args.cdn:      lambda: cmd_cdn_only(domain),
        args.tech:     lambda: cmd_tech_only(domain),
        args.takeover: lambda: cmd_takeover_only(domain),
        args.wildcard: lambda: cmd_wildcard_only(domain),
        args.dirscan:  lambda: cmd_dirscan_only(domain, args.dirlist, args.threads),
    }
    fired = [fn for flag, fn in standalone.items() if flag]
    if fired:
        for fn in fired:
            fn()
        print()
        return

    t0 = time.time()

    do_passive  = args.all or args.passive_only  or (not args.brute_only)
    do_brute    = args.all or args.brute_only    or (not args.passive_only)
    do_live     = not args.no_live
    do_dir      = args.dirbrute
    do_wildcard = do_brute and not args.no_wildcard

    stages = sum([do_wildcard, do_passive, do_brute, do_live, do_dir, True])
    stage  = 0

    all_subs   = set()
    resolved   = {}
    wc_ips     = set()
    wc_hit     = False
    live       = []
    dir_res    = {}

    if do_wildcard:
        stage += 1
        section_header(stage, stages, "WILDCARD DNS DETECTION")
        wc_hit, wc_ips = detect_wildcard(domain)

    if do_passive:
        stage += 1
        section_header(stage, stages, "PASSIVE OSINT ENUMERATION  (11 SOURCES)")
        psubs, passive_log = run_passive(domain)
        all_subs.update(psubs)
        print()
        ok(f"Passive total: {len(psubs)} unique subdomains across 11 sources")

    if do_brute:
        stage += 1
        section_header(stage, stages, "ACTIVE DNS BRUTE-FORCE ENUMERATION")
        wl = load_list(args.wordlist)
        info(f"Wordlist: {args.wordlist} ({len(wl)} entries)")
        br = run_bruteforce(domain, wl, threads=args.threads)
        if wc_ips:
            br = filter_wildcards(br, wc_ips)
        resolved.update(br)
        all_subs.update(br.keys())

    all_subs.add(domain)

    print()
    print(W + "  " + "="*65)
    print(C + f"  <<  DISCOVERED SUBDOMAINS  >> ({len(all_subs)} total)")
    print(W + "  " + "="*65)
    print_subdomain_section(all_subs, resolved)

    if do_live and all_subs:
        stage += 1
        section_header(stage, stages, "LIVE HTTP/HTTPS PROBE")
        live = run_liveprobe(sorted(all_subs), threads=args.threads)
        print()
        print(W + "  " + "="*65)
        print(C + f"  <<  LIVE HOSTS TABLE  >> ({len(live)} alive)")
        print(W + "  " + "="*65)
        print_live_section(live)

        section_header(stage, stages, "WAF / CDN / TECHNOLOGY FINGERPRINTING")
        print_fingerprint_section(live)

    if do_dir and live:
        stage += 1
        section_header(stage, stages, "DIRECTORY BRUTE-FORCE")
        from dirbrute import run_dirbrute
        dir_res = run_dirbrute(live, wordlist_path=args.dirlist, threads=args.threads, max_targets=5)
        print()
        print(W + "  " + "="*65)
        print(C + "  <<  DIRECTORY BRUTE-FORCE RESULTS  >>")
        print(W + "  " + "="*65)
        print_dir_section(dir_res)

    stage += 1
    section_header(stage, stages, "GENERATING REPORTS  (JSON / CSV / HTML)")
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    elapsed = time.time() - t0
    data = build_data(domain, all_subs, resolved, live, dir_res, elapsed, wc_hit)
    gen_json(data, f"{args.output}.json")
    gen_csv (data, f"{args.output}.csv")
    url = gen_html(data, f"{args.output}.html", auto_open=not args.no_open)

    print_summary(domain, all_subs, live, elapsed, url)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(Fore.RED + "\n\n  [!] Interrupted. Exiting.\n")
        sys.exit(0)
