# OBootX — offline Linux boot-chain security auditor (read-only).
#
# Audits GRUB2 and systemd-boot, the kernel command line, Secure Boot / MOK,
# the initramfs, /boot and the ESP permissions, and boot-disk encryption —
# strictly read-only and offline, scanning the files on this host (or a mounted
# root) without changing the boot configuration.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

from .identity import __author__, __license__, __version__, __website__
