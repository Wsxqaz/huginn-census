# Same module, unlinked from the module list after it registers its hooks.
modprobe nfnetlink_hook 2>/dev/null || true
make -C kmod
insmod kmod/hgn_hook.ko hide=1 nf=1 kp=1 tp=1 tpcall=1
! grep hgn_hook /proc/modules
test -e /sys/module/hgn_hook/initstate
cat /sys/kernel/tracing/enabled_functions
