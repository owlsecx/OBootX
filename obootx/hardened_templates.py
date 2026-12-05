from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .demo import _HARD_CMDLINE
from .findings import CATEGORIES, PRODUCTS
from .rules import RULES

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "grub": ("grub-hardened.txt", """# ── /etc/default/grub (OBootX hardened baseline) ─────────────────
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_TIMEOUT_STYLE=menu
GRUB_DISABLE_RECOVERY="true"
GRUB_DISABLE_OS_PROBER=true
GRUB_DISABLE_SUBMENU=y
GRUB_CMDLINE_LINUX_DEFAULT="quiet"
GRUB_CMDLINE_LINUX=\"""" + _HARD_CMDLINE + """\"
# GRUB_ENABLE_CRYPTODISK=y          # if /boot lives on LUKS1/LUKS2(pbkdf2)

# ── /etc/grub.d/01_password  (chmod 700, root:root) ─────────────
#!/bin/sh
# hash: grub-mkpasswd-pbkdf2 --iteration-count=100000
cat <<'EOF_GRUB'
set superusers="root"
password_pbkdf2 root grub.pbkdf2.sha512.100000.<salt>.<hash>
EOF_GRUB

# ── allow normal boot, protect editing / other entries ─────────
#   sed -i 's/^CLASS="\\(.*\\)"/CLASS="\\1 --unrestricted"/' /etc/grub.d/10_linux   (default entry only)
#   update-grub   ||   grub2-mkconfig -o /boot/grub2/grub.cfg
#   chmod 600 /boot/grub*/grub.cfg ; chown root:root /boot/grub*/grub.cfg
"""),
    "sdboot": ("loader.conf", """# ── /boot/loader/loader.conf  (OBootX hardened baseline) ────────
default @saved
timeout 0
editor no
auto-entries no
auto-firmware no
console-mode keep
secure-boot-enroll manual

# ── /etc/kernel/cmdline  (UKI / kernel-install) ─────────────────
# root=UUID=<uuid> ro """ + _HARD_CMDLINE + """
#
# ESP in /etc/fstab:  UUID=XXXX-XXXX /efi vfat umask=0077,shortname=winnt 0 1
# Sign UKIs with sbctl / systemd-ukify and enrol keys; never ship Shell.efi on the ESP.
"""),
    "cmdline": ("cmdline-hardened.txt", """# OBootX hardened kernel command line (append to the existing root= / ro):
""" + _HARD_CMDLINE + """
#
# AMD hosts: replace intel_iommu=on with amd_iommu=force_isolation
# SELinux distros: lsm=landlock,lockdown,yama,integrity,selinux,bpf selinux=1 enforcing=1
# Never on production: mitigations=off nokaslr init=/bin/sh rd.break single systemd.debug-shell
"""),
    "dracut": ("99-obootx-hardening.conf", """# /etc/dracut.conf.d/99-obootx-hardening.conf
hostonly="yes"
early_microcode="yes"
umask=0077
omit_dracutmodules+=" debug "
# Never list private keys / keyfiles in install_items — use TPM2 instead:
#   systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 /dev/<luks>
kernel_cmdline="rd.shell=0 rd.emergency=reboot"
"""),
    "initramfs-tools": ("initramfs.conf", """# /etc/initramfs-tools/initramfs.conf (OBootX hardened baseline)
MODULES=dep
BUSYBOX=auto
COMPRESS=zstd
UMASK=0077

# /etc/cryptsetup-initramfs/conf-hook — only when /boot itself is encrypted:
# KEYFILE_PATTERN=

# /etc/dropbear/initramfs/config
DROPBEAR_OPTIONS="-s -j -k -p 2222 -c cryptroot-unlock"
# /etc/dropbear/initramfs/authorized_keys  (chmod 600)
# command="/usr/bin/cryptroot-unlock",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA...
"""),
}


def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OBX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  component   : " + PRODUCTS.get(r["product"], r["product"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
