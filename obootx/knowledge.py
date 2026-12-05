from __future__ import annotations

import re
from typing import List, Tuple

from .configuration import CONFIG
from .paths import cmd_params, norm_key

_SHELL_INIT_RE = re.compile(r"(^|/)(sh|bash|dash|zsh|ash|ksh|busybox|csh|tcsh|fish|rbash|sulogin)$")


_STD_INIT_RE = re.compile(r"^(/sbin/init|/usr/sbin/init|/lib/systemd/systemd|/usr/lib/systemd/systemd|"
                          r"/sbin/openrc-init|/sbin/runit-init|/init)$")


_RESCUE_TOKENS = {"single", "s", "1", "emergency", "rescue", "-s"}


_RESCUE_UNITS = ("rescue.target", "emergency.target", "rescue", "emergency", "single")


_SPEC_OFF_KEYS: Tuple[str, ...] = ("mds", "tsx_async_abort", "mmio_stale_data", "l1tf", "retbleed", "srbds",
                                   "gather_data_sampling", "spec_rstack_overflow", "reg_file_data_sampling",
                                   "spectre_bhi", "l1d_flush", "kvm.nx_huge_pages", "spec_rstack_overflow")


_TEST_KEY_RE = re.compile(r"(DO NOT TRUST|DO NOT SHIP|AMI Test|Test PK|Test KEK|Test Key|Example|"
                          r"Debug key|DEMO|Insecure)", re.I)


_SECRET_NAME_RE = re.compile(
    r"(ssh_host_[a-z0-9]+_key$|/id_(rsa|dsa|ecdsa|ed25519)$|\.key$|\.pem$|keyfile|crypto_keyfile\.bin$|"
    r"\.luks$|luks.*key|/etc/shadow$|/etc/gshadow$|dropbear_.*_host_key$|private|\.p12$|\.pfx$|"
    r"/root/\.ssh/|secret|\.jwk$|wpa_supplicant.*\.conf$)", re.I)


_SECRET_NAME_OK_RE = re.compile(r"(/lib/firmware/|/usr/share/|\.ko(\.[gx]z|\.zst)?$|/sys/|public|\.pub$|"
                                r"/proc/|keyutils|/bin/|/sbin/|\.so(\.[0-9]+)*$|/modules/|keymap|keyboard|"
                                r"/etc/cryptsetup-initramfs/|ca-certificates|/usr/lib/)", re.I)


_PRIVKEY_MAGIC = (b"-----BEGIN OPENSSH PRIVATE KEY-----", b"-----BEGIN RSA PRIVATE KEY-----",
                  b"-----BEGIN EC PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----",
                  b"-----BEGIN DSA PRIVATE KEY-----", b"-----BEGIN ENCRYPTED PRIVATE KEY-----")


_GRUB_CFG_CANDIDATES: Tuple[str, ...] = (
    "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/efi/EFI/ubuntu/grub.cfg", "/boot/efi/EFI/debian/grub.cfg",
    "/boot/efi/EFI/fedora/grub.cfg", "/boot/efi/EFI/redhat/grub.cfg", "/boot/efi/EFI/centos/grub.cfg",
    "/boot/efi/EFI/rocky/grub.cfg", "/boot/efi/EFI/almalinux/grub.cfg", "/boot/efi/EFI/opensuse/grub.cfg",
)


_GRUB_USERCFG: Tuple[str, ...] = ("/boot/grub/user.cfg", "/boot/grub2/user.cfg")


_GRUB_ENV: Tuple[str, ...] = ("/boot/grub/grubenv", "/boot/grub2/grubenv")


_LOADER_DIRS: Tuple[str, ...] = ("/boot/loader", "/boot/efi/loader", "/efi/loader")


_ESP_DIRS: Tuple[str, ...] = ("/boot/efi", "/efi", "/boot")


_EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


_EFI_SHIM = "605dab50-e046-4300-abb6-3dd810dd8b23"


def classify_dangerous(tokens: List[str]) -> List[Tuple[str, str]]:
    """Return (rule_id, evidence) for every dangerous token in a cmdline."""
    out: List[Tuple[str, str]] = []
    for t in tokens:
        k, _, v = t.partition("=")
        nk = norm_key(k)
        lv = v.lower()
        if nk == "init" and v:
            if _SHELL_INIT_RE.search(v):
                out.append(("OBX-300", t))
            elif not _STD_INIT_RE.match(v):
                out.append(("OBX-348", t))
        elif nk in ("rd.break", "rdbreak"):
            out.append(("OBX-301", t))
        elif nk == "rd.shell" and lv not in ("0", "no", "false"):
            out.append(("OBX-304", t))
        elif nk == "rd.emergency" and lv in ("", "shell"):
            out.append(("OBX-304", t))
        elif t.lower() in _RESCUE_TOKENS and not v:
            out.append(("OBX-302", t))
        elif nk in ("systemd.unit", "rd.systemd.unit") and lv in _RESCUE_UNITS:
            out.append(("OBX-302", t))
        elif nk in ("systemd.debug_shell", "rd.systemd.debug_shell") and lv not in ("0", "no", "false", "off"):
            out.append(("OBX-303", t))
        elif nk == "nokaslr":
            out.append(("OBX-305", t))
        elif nk == "norandmaps":
            out.append(("OBX-306", t))
        elif nk in ("kgdboc", "kgdbwait", "kgdbdbgp", "kgdbcon", "kdb"):
            out.append(("OBX-307", t))
        elif nk == "sysrq_always_enabled":
            out.append(("OBX-308", t))
        elif nk in ("ignore_loglevel", "debug", "rd.debug", "initcall_debug") or \
                (nk in ("systemd.log_level", "rd.systemd.log_level") and lv == "debug") or \
                (nk == "loglevel" and lv in ("7", "8")):
            out.append(("OBX-309", t))
        elif nk == "module.sig_enforce" and lv in ("0", "n", "no"):
            out.append(("OBX-349", t))
        elif nk == "mitigations" and lv == "off":
            out.append(("OBX-340", t))
        elif (nk == "spectre_v2" and lv == "off") or nk == "nospectre_v2" or \
                (nk == "spectre_v2_user" and lv == "off"):
            out.append(("OBX-341", t))
        elif nk == "nospectre_v1":
            out.append(("OBX-342", t))
        elif (nk == "pti" and lv == "off") or nk in ("nopti", "nokaiser"):
            out.append(("OBX-343", t))
        elif nk in _SPEC_OFF_KEYS and lv == "off":
            out.append(("OBX-344", t))
        elif (nk == "spec_store_bypass_disable" and lv == "off") or nk == "nospec_store_bypass_disable" or \
                (nk == "ssbd" and lv == "force-off"):
            out.append(("OBX-345", t))
        elif nk in ("nosmep", "nosmap") or (nk == "noexec" and lv == "off") or nk == "noexec32":
            out.append(("OBX-346", t))
        elif nk == "tsx" and lv == "on":
            out.append(("OBX-347", t))
        elif nk == "audit" and lv in ("0", "off"):
            out.append(("OBX-331", t))
        elif nk == "selinux" and lv == "0":
            out.append(("OBX-333", t))
        elif nk == "apparmor" and lv == "0":
            out.append(("OBX-334", t))
        elif nk == "enforcing" and lv == "0":
            out.append(("OBX-335", t))
        elif (nk == "security" and lv in ("none", "")) or \
                (nk == "lsm" and not re.search(r"(selinux|apparmor|smack|tomoyo)", lv)):
            out.append(("OBX-336", t))
        elif (nk == "iommu" and lv in ("pt", "off")) or (nk == "iommu.passthrough" and lv in ("1", "y")) or \
                (nk in ("intel_iommu", "amd_iommu") and lv == "off"):
            out.append(("OBX-322", t))
    return out


_SHELL_LIKE = {"OBX-300", "OBX-301", "OBX-302", "OBX-303", "OBX-304"}


def missing_hardening(tokens: List[str]) -> List[Tuple[str, str]]:
    """Return (rule_id, evidence) for hardening parameters absent from the *effective* cmdline."""
    p = cmd_params(tokens)
    out: List[Tuple[str, str]] = []
    if p.get("lockdown", "").lower() not in ("integrity", "confidentiality"):
        out.append(("OBX-310", "lockdown=" + p.get("lockdown", "<absent>")))
    if p.get("module.sig_enforce", "").lower() not in ("1", "y", "yes") and "OBX-349" not in \
            [r for r, _ in classify_dangerous(tokens)]:
        out.append(("OBX-311", "module.sig_enforce=<absent>"))
    if "slab_nomerge" not in p:
        out.append(("OBX-312", "slab_nomerge <absent>"))
    if p.get("init_on_alloc", "") not in ("1",):
        out.append(("OBX-313", "init_on_alloc=" + p.get("init_on_alloc", "<absent>")))
    if p.get("init_on_free", "") not in ("1",):
        out.append(("OBX-314", "init_on_free=" + p.get("init_on_free", "<absent>")))
    if p.get("page_alloc.shuffle", "") not in ("1", "y"):
        out.append(("OBX-315", "page_alloc.shuffle=" + p.get("page_alloc.shuffle", "<absent>")))
    if p.get("pti", "") != "on" and "nopti" not in p and p.get("pti", "") != "off":
        out.append(("OBX-316", "pti=" + p.get("pti", "<absent>")))
    if p.get("randomize_kstack_offset", "").lower() not in ("on", "1", "y"):
        out.append(("OBX-317", "randomize_kstack_offset=" + p.get("randomize_kstack_offset", "<absent>")))
    if p.get("debugfs", "") not in ("off", "no-mount"):
        out.append(("OBX-318", "debugfs=" + p.get("debugfs", "<absent>")))
    if p.get("vsyscall", "") != "none":
        out.append(("OBX-319", "vsyscall=" + p.get("vsyscall", "<absent>")))
    iommu_on = (p.get("intel_iommu", "").startswith("on") or p.get("amd_iommu", "") in ("on", "force_isolation")
                or p.get("iommu", "") == "force")
    if CONFIG.get("require_iommu", True) and not iommu_on and p.get("iommu", "") not in ("pt", "off"):
        out.append(("OBX-320", "intel_iommu / amd_iommu / iommu=force <absent>"))
    if p.get("iommu.strict", "") not in ("1", "y"):
        out.append(("OBX-321", "iommu.strict=" + p.get("iommu.strict", "<absent>")))
    if "disable_early_pci_dma" not in p.get("efi", ""):
        out.append(("OBX-323", "efi=" + p.get("efi", "<absent>")))
    if p.get("oops", "") != "panic":
        out.append(("OBX-324", "oops=" + p.get("oops", "<absent>")))
    if p.get("audit", "") not in ("1", "on", "0", "off"):
        out.append(("OBX-330", "audit=<absent>"))
    if p.get("audit", "") in ("1", "on"):
        try:
            bl = int(p.get("audit_backlog_limit", "0"))
        except ValueError:
            bl = 0
        if bl < 8192:
            out.append(("OBX-332", "audit_backlog_limit=" + p.get("audit_backlog_limit", "<absent>")))
    return out
