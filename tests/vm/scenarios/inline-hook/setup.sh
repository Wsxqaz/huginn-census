# Patch security_socket_connect's entry with an inline jmp into hgn_inline
# (the eptile technique: no hook API, not in any registration list).
# huginn should detect this as an Inconsistent InlineHook.
make -C kmod
insmod kmod/hgn_inline.ko
grep hgn_inline /proc/modules
grep security_socket_connect /proc/kallsyms | head -3
