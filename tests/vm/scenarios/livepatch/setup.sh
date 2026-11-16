# A livepatch replacing cmdline_proc_show, left visible in sysfs.
make -C kmod
insmod kmod/hgn_lp.ko
for _ in $(seq 100); do [ "$(cat /sys/kernel/livepatch/hgn_lp/transition)" = 0 ] && break; sleep 0.1; done
grep -x "hgn livepatched" /proc/cmdline
