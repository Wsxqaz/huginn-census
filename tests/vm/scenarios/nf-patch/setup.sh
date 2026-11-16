# A netfilter hook rewritten in place: the module registers an ipv4 local_in
# hook whose nf_hook_ops names hgn_nf_orig, then overwrites the live hook entry
# to point at hgn_nf_patched. nfnetlink_hook still dumps the registered ops, so
# it reports hgn_nf_orig; the memory walk reads the entry and sees the swap.
modprobe nfnetlink_hook
make -C kmod
insmod kmod/hgn_hook.ko nfpatch=1
grep hgn_hook /proc/modules
