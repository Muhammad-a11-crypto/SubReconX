"""
banner.py - SubReconX | Skull banner + terminal UI helpers (red-team CLI theme)
"""
import sys, time, os
from colorama import Fore, Style, init
init(autoreset=True)

R  = Fore.RED    + Style.BRIGHT
G  = Fore.GREEN  + Style.BRIGHT
Y  = Fore.YELLOW + Style.BRIGHT
C  = Fore.CYAN   + Style.BRIGHT
W  = Fore.WHITE  + Style.BRIGHT
M  = Fore.MAGENTA+ Style.BRIGHT
DG = Fore.GREEN
RS = Style.RESET_ALL

SKULL = [
    r"          .ood888888888boo.          ",
    r"       .od888P^^^^^^^^^^Y888bo.       ",
    r"     .od8888^              ^8888bo.   ",
    r"    d888P^   .oob      dbo.   ^Y888b  ",
    r"   d888'    d8888b    d8888b    `888b ",
    r"  d888'     Y8888P    Y8888P     `888b",
    r"  8888        ^^        ^^         888",
    r"  8888    ()              ()       888",
    r"  Y888b     `-.________.-'        d888",
    r"   Y888b       |  ##  |          d888' ",
    r"    Y888b   .oo|  ##  |oo.      d888'  ",
    r"     Y8888oo88 |______| 88oo8888'      ",
    r"      ^Y8888888|      |8888888P^       ",
    r"          ^^^^^|______|^^^^^           ",
]

TYPE_DELAY = 0.012


def _type(line, color):
    sys.stdout.write(color)
    for ch in line:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(TYPE_DELAY)
    sys.stdout.write(RS + "\n")


def animate_skull():
    """Draws the skull line-by-line, red-team boot-sequence style."""
    for line in SKULL:
        _type(line, R)
    time.sleep(0.15)


def show_banner():
    os.system("clear")
    print()
    animate_skull()

    title = r"""
   _____       _      ____                      __  __
  / ____|     | |    |  _ \                    \ \/ /
 | (___  _   _| |__  | |_) | ___  ___ ___  _ __ \  /
  \___ \| | | | '_ \ |  _ < / _ \/ __/ _ \| '_ \ /  \
  ____) | |_| | |_) || |_) |  __/ (_| (_) | | | / /\ \
 |_____/ \__,_|_.__/ |____/ \___|\___\___/|_| |_/_/  \_\
"""
    print(R + title + RS)

    print(W + "  " + "=" * 65)
    print(C + "     OFFENSIVE RECON FRAMEWORK  //  SUBDOMAIN + ATTACK-SURFACE MAPPER")
    print(W + "  " + "=" * 65)
    print(DG + "   Modules    : 11x Passive OSINT | DNS Brute-Force | Live Probe")
    print(DG + "                WAF / CDN / Tech Fingerprint | Takeover | Dir Brute")
    print(DG + "   Output     : JSON / CSV / HTML (dark red-team report)")
    print(W + "  " + "=" * 65)
    print(M  + '   "Recon is the war before the war."')
    print(W + "  " + "=" * 65)
    print(Y + "   Created by : Muhammad Zubair & Menahil Munir")
    print(W + "  " + "=" * 65)
    print(Y + "   [!] Authorized security testing only. You are responsible")
    print(Y + "       for having explicit written permission to scan the target.")
    print(W + "  " + "=" * 65 + "\n")


def section_header(num, total, title, color=C):
    bar_filled = "#" * num
    bar_empty  = "." * (total - num)
    print()
    print(W  + "  +" + "=" * 63 + "+")
    print(R  + f"  |  [STAGE {num}/{total}]  " + color + f"<< {title} >>" + W + " " * max(0, 38 - len(title)) + "|")
    print(G  + f"  |  Progress: {bar_filled}{bar_empty}" + " " * max(0, 51 - num - total + num) + W + "  |")
    print(W  + "  +" + "=" * 63 + "+")
    print()


def print_table(headers, rows, col_colors=None):
    if not rows:
        print(Fore.YELLOW + "    [!] No results.\n")
        return
    widths = [max(len(str(h)), max((len(str(r[i])) for r in rows), default=0))
              for i, h in enumerate(headers)]
    widths = [min(w, 45) for w in widths]
    sep = "  +" + "+".join("-" * (w + 2) for w in widths) + "+"
    print(sep)
    print("  |" + "|".join(f" {C}{str(h).upper():<{w}}{RS} " for h, w in zip(headers, widths)) + "|")
    print(sep)
    for row in rows:
        cells = []
        for i, (cell, w) in enumerate(zip(row, widths)):
            val = str(cell)[:w]
            clr = col_colors[i] if col_colors and i < len(col_colors) else Fore.WHITE
            cells.append(f" {clr}{val:<{w}}{RS} ")
        print("  |" + "|".join(cells) + "|")
    print(sep + "\n")
