#!/bin/sh
# /usr/local/lib/dotfiles/nvidia-open-dkms-compat.sh
#
# Invoked automatically by DKMS inside its temporary build/ directory via
# /etc/dkms/nvidia-current-open.conf before compiling nvidia-current-open.
#
# Fixes Debian 13 (trixie) Linux 6.12.100+ (`6.12.117+deb13`, `6.12.121+deb13`, …)
# where `pci_resize_resource()` changed from 3 arguments to 4 arguments
# (`int exclude_bars`), while Debian's `nvidia-open-kernel-dkms` 550.163.01-2
# still passes 3 arguments in `nvidia/nv-pci.c`.
#
# Because this runs ONLY on DKMS's temporary build/ copy (never /usr/src/),
# `debsums` package integrity stays 100% clean, and because it uses C11
# `_Generic`, the same build compiles cleanly on both <6.12.100 (3-arg) and
# >=6.12.100 (4-arg) kernels, becoming a silent no-op on newer upstream drivers.
set -eu

target="nvidia/nv-pci.c"
[ -f "$target" ] || exit 0
grep -q 'NV_CALL_PCI_RESIZE' "$target" && exit 0
grep -q 'r = pci_resize_resource(pci_dev, NV_GPU_BAR1, requested_size);' "$target" || exit 0

tmp="${target}.dotfiles-tmp.$$"
awk '
  index($0, "r = pci_resize_resource(pci_dev, NV_GPU_BAR1, requested_size);") > 0 && !done {
    print "#define NV_CALL_PCI_RESIZE(dev, bar, sz) \\"
    print "    _Generic((pci_resize_resource), \\"
    print "        int (*)(struct pci_dev *, int, int, int): \\"
    print "            ((int (*)(struct pci_dev *, int, int, int))pci_resize_resource)((dev), (bar), (sz), 0), \\"
    print "        default: \\"
    print "            ((int (*)(struct pci_dev *, int, int))pci_resize_resource)((dev), (bar), (sz)))"
    print "    r = NV_CALL_PCI_RESIZE(pci_dev, NV_GPU_BAR1, requested_size);"
    print "#undef NV_CALL_PCI_RESIZE"
    done = 1
    next
  }
  { print }
' "$target" > "$tmp"

mv -f "$tmp" "$target"
echo "[dotfiles-dkms-compat] Patched nvidia/nv-pci.c for Linux 6.12.100+ 4-arg pci_resize_resource() ABI"
