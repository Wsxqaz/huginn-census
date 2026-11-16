# Same module, unlinked from the module list after it registers its hooks.
modprobe nfnetlink_hook 2>/dev/null || true
make -C kmod
# 6.12+ only: also take a free LSM file_open slot.
lsm=$(awk '$3 == "static_calls_table" {print "lsm_table=0x" $1}' /proc/kallsyms)
insmod kmod/hgn_hook.ko hide=1 nf=1 nfdev=1 kp=1 tp=1 tpcall=1 nb=1 $lsm
! grep hgn_hook /proc/modules
test -e /sys/module/hgn_hook/initstate
cat /sys/kernel/tracing/enabled_functions
