# A netfilter hook hidden from the nfnetlink_hook dump while it stays in the
# namespace's hook table. The module registers an ipv4 local_in hook, then an
# IPMODIFY ftrace op on nfnl_hook_dump_one drops that hook from the netlink
# dump. nfnetlink_hook must be loaded for there to be a dump to compare.
modprobe nfnetlink_hook
make -C kmod
insmod kmod/hgn_hook.ko hidenf=1
grep hgn_hook /proc/modules
