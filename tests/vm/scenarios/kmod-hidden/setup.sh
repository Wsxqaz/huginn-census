# Same module, unlinked from the module list after it registers its hook.
make -C kmod
insmod kmod/hgn_hook.ko hide=1
! grep hgn_hook /proc/modules
test -e /sys/module/hgn_hook/initstate
cat /sys/kernel/tracing/enabled_functions
