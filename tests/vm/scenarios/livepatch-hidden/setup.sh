# The same livepatch, with its /sys/kernel/livepatch directory removed after it
# is enabled. It stays registered and applied.
make -C kmod
insmod kmod/hgn_lp.ko hide=1
for _ in $(seq 100); do grep -qx "hgn livepatched" /proc/cmdline && break; sleep 0.1; done
grep -x "hgn livepatched" /proc/cmdline
! test -e /sys/kernel/livepatch/hgn_lp
