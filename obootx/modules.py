from __future__ import annotations

from .recognise import why_unknown
from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity import __author__, __license__, __version__, __website__
from .ansi import C, color
from .audit import _COMPONENTS, filter_min, run_audit
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import run_demo
from .findings import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .paths import is_world_readable, mode_str
from .rendering import render_findings, render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_clipboard, offer_export, offer_save
from .secure_boot import scan_initramfs
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (path_is_file(p) or (allow_dir and path_is_dir(p))):
        err("Not found: " + str(p))
        return None
    return p


def _run_and_show(root: Optional[str], label: str, cmdline: Optional[str] = None,
                  sb_state: Optional[str] = None, mok_list: Optional[str] = None,
                  live_mokutil: bool = False, only: Optional[List[str]] = None) -> None:
    steps = [c[1] for c in _COMPONENTS if not only or c[0] in only]
    for i, s in enumerate(steps, 1):
        print(progress_bar(i, len(steps), label=s), end="\r")
    print()
    res = spinner_run(lambda: run_audit(root, cmdline=cmdline, sb_state=sb_state, mok_list=mok_list,
                                        live_mokutil=live_mokutil, only=only), "auditing boot chain")
    if not res["reports"]:
        warn("Nothing of a boot chain found there, not graded.")
        return
    _show_result(res, label)


def _optional_file(prompt: str) -> Optional[str]:
    raw = ask(prompt + " (blank = skip)").strip().strip("'\"")
    if not raw:
        return None
    if not path_is_file(Path(raw).expanduser()):
        warn("Not found, skipped: " + raw)
        return None
    why = why_unknown(Path(raw).expanduser())
    if why:
        warn("Skipped: " + why)
        return None
    return raw


def module_audit_local() -> None:
    print_header("Audit this host's boot chain")
    hint("Reads /etc/default/grub, /boot, /proc/cmdline, efivars … Read-only, no network.")
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        warn("Not running as root — some /boot files and efivars may be unreadable.")
    live = confirm("Also query `mokutil --sb-state / --list-enrolled` (read-only)?", True)
    _run_and_show(None, "localhost", live_mokutil=live)


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted disk image, VM snapshot or rescue mount — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    sb = _optional_file("mokutil --sb-state export")
    mok = _optional_file("mokutil --list-enrolled export")
    cl = ask("Kernel cmdline override (blank = from tree)").strip() or None
    _run_and_show(str(p), _safe_name(str(p)), cmdline=cl, sb_state=sb, mok_list=mok)


def module_cmdline() -> None:
    print_header("Analyse a kernel command line")
    hint("Paste /proc/cmdline, GRUB_CMDLINE_LINUX or a loader entry 'options' line.")
    cl = ask("cmdline")
    if not cl:
        return
    _run_and_show("/nonexistent-obootx-root", "cmdline", cmdline=cl, only=["cmdline"])


def module_secureboot() -> None:
    print_header("Secure Boot / MOK state")
    hint("Use exports from `mokutil --sb-state > sb.txt` and `mokutil --list-enrolled > mok.txt`, or the live host.")
    sb = _optional_file("sb-state file")
    mok = _optional_file("list-enrolled file")
    live = False
    if not sb and not mok:
        live = confirm("No files given — query efivars / mokutil on this host?", True)
    _run_and_show(None, "secureboot", sb_state=sb, mok_list=mok, live_mokutil=live, only=["secureboot"])


def module_initrd_scan() -> None:
    print_header("Inspect an initramfs image")
    hint("gzip / xz / lzma / uncompressed cpio (incl. early-microcode prefix). zstd / lz4 need lsinitramfs.")
    p = _ask_path("Path to initrd / initramfs image")
    if not p:
        return
    res = spinner_run(lambda: scan_initramfs(p, int(CONFIG.get("max_initrd_mb", 256))), "unpacking")
    if res["error"]:
        warn(res["error"])
        return
    ok("Formats: " + " + ".join(res["formats"]) + "   members: " + str(res["files"]))
    info("Mode: " + mode_str(p))
    if not res["secrets"]:
        ok("No private keys or secret-looking files found.")
        return
    for name, why in res["secrets"]:
        print("  │ " + sev_label("high") + " " + name + color("  (" + why + ")", C.DIM))
    if is_world_readable(p):
        print("  │ " + sev_label("critical") + " image is world-readable: " + mode_str(p))


def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)


def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Product", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OBX-101 or 101)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_hardening_template() -> None:
    print_header("Hardened boot-chain templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): HARDENED_TEMPLATES[k][0] + "  (" + k + ")" for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)


def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OBootX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "obootx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OBootX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Scope: GRUB2, systemd-boot, kernel cmdline, Secure Boot / MOK, initramfs, /boot permissions.")
    hint("Runtime sysctl, generic host hardening and AppArmor / SELinux policy are left to OSysctl,")
    hint("OHardn, OAppArmor and OSeLinux — OBootX only checks the boot-time switches.")
    hint("Secrets (GRUB passwords, hashes, keys) are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
