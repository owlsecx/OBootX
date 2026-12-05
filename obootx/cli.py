from __future__ import annotations

from .ansi import set_no_color

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, __website__
from .audit import _COMPONENTS, filter_min, run_audit, worst_severity
from .configuration import CONFIG
from .demo import run_demo
from .findings import SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .paths import mode_str
from .rendering import EXPORTERS, _md_esc, render_result
from .rules import RULES
from .secure_boot import scan_initramfs

_EPILOG = """examples:
  OBootX --scan                                         audit this host (read-only)
  OBootX --scan --mokutil                               … and query mokutil --sb-state / --list-enrolled
  OBootX --root /mnt/image                              audit an offline tree / mounted disk image
  OBootX --cmdline "$(cat /proc/cmdline)" --only cmdline
  OBootX --root /mnt/img --sb-state sb.txt --mok-list mok.txt --sarif -o obootx.sarif --fail-on high
  OBootX --initrd /boot/initrd.img-6.1.0                scan one initramfs for keys / secrets
  OBootX --list-rules --format md
  OBootX --explain OBX-101
  OBootX --template grub > grub-hardened.txt
  OBootX --demo                                         self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(8) +
                 r["category"].ljust(13) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OBootX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OBootX — offline, read-only Linux boot-chain security auditor")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root (mounted image / tree)")
    parser.add_argument("--scan", action="store_true", help="audit this host (default when no other input)")
    parser.add_argument("--cmdline", metavar="STRING", help="kernel command line to analyse instead of /proc/cmdline")
    parser.add_argument("--sb-state", metavar="FILE", help="text export of `mokutil --sb-state`")
    parser.add_argument("--mok-list", metavar="FILE", help="text export of `mokutil --list-enrolled`")
    parser.add_argument("--mokutil", action="store_true", help="run mokutil read-only on this host")
    parser.add_argument("--initrd", metavar="IMAGE", help="scan one initramfs image and exit")
    parser.add_argument("--only", metavar="LIST",
                        help="comma list of components: " + ",".join(c[0] for c in _COMPONENTS))
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip /boot & ESP permission checks")
    parser.add_argument("--no-initrd-scan", action="store_true", help="do not unpack initramfs images")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OBX-101)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OBootX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_initrd_scan:
        CONFIG["scan_initramfs"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)
    if args.initrd:
        p = Path(args.initrd).expanduser()
        if not p.is_file():
            print(f"[ERROR] not found: {args.initrd}", file=sys.stderr)
            return 1
        res = scan_initramfs(p, int(CONFIG.get("max_initrd_mb", 256)))
        res["image"] = str(p)
        res["mode"] = mode_str(p)
        if fmt == "json":
            return _emit(json.dumps(res, indent=2), args.output)
        L = ["image   : " + str(p), "mode    : " + res["mode"], "formats : " + " + ".join(res["formats"]),
             "members : " + str(res["files"])]
        if res["error"]:
            L.append("error   : " + res["error"])
        for name, why in res["secrets"]:
            L.append("[HIGH] " + name + "  (" + why + ")")
        rc = _emit("\n".join(L), args.output)
        if res["secrets"] and args.fail_on and args.fail_on != "none" and sev_at_least("high", args.fail_on):
            return 2
        return rc

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    for fopt in (args.sb_state, args.mok_list):
        if fopt and not Path(fopt).expanduser().is_file():
            print(f"[ERROR] not found: {fopt}", file=sys.stderr)
            return 1
    only = None
    if args.only:
        only = [x.strip() for x in args.only.split(",") if x.strip()]
        bad = [x for x in only if x not in {c[0] for c in _COMPONENTS}]
        if bad:
            print(f"[ERROR] unknown component(s): {', '.join(bad)}", file=sys.stderr)
            return 1
    result = run_audit(args.root, cmdline=args.cmdline, sb_state=args.sb_state, mok_list=args.mok_list,
                       live_mokutil=args.mokutil, only=only)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
