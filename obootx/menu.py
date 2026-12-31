from __future__ import annotations

from .modules import module_compare
import sys
import time

from . import ansi as ui
from .identity import __website__
from .ansi import C, clear, color, pause, terminal_width
from .modules import module_about, module_audit_local, module_audit_root, module_category_view, module_cmdline, module_demo, module_explain, module_hardening_template, module_initrd_scan, module_rules, module_secureboot, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit This Host",      "GRUB / sd-boot / cmdline / SB / initramfs"),
    ("2",  C.GREEN,   "Audit Offline Root",   "mounted image / rescue tree (--root)"),
    ("3",  C.GREEN,   "Analyse cmdline",      "paste a kernel command line"),
    ("4",  C.GREEN,   "Secure Boot / MOK",    "mokutil exports or efivars"),
    ("5",  C.GREEN,   "Inspect initramfs",    "cpio scan for keys / secrets"),
    ("6",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("7",  C.MAGENTA, "Hardened Templates",   "grub / loader.conf / cmdline / dracut"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened boot chain"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]


_DISPATCH = {
    "1": module_audit_local,
    "2": module_audit_root,
    "3": module_cmdline,
    "4": module_secureboot,
    "5": module_initrd_scan,
    "6": module_category_view,
    "7": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
