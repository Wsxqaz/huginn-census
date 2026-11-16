# The module takes a file_open slot of the LSM static call table that no LSM
# claimed, as a rootkit would: static call pointed at its function, slot
# turned on, no security_hook_list. Static call tables exist from 6.12 only.
make -C kmod
table=$(awk '$3 == "static_calls_table" {print $1}' /proc/kallsyms)
test -n "$table"
insmod kmod/hgn_hook.ko lsm_table=0x$table
grep hgn_hook /proc/modules
