# Same-named nft chain on the host and in a named namespace, plus a chain in an
# anonymous namespace that only a process holds (like a container without a bind mount).
modprobe nfnetlink_hook
nft add table inet hgn
nft add chain inet hgn input '{ type filter hook input priority 0; }'

ip netns add hgnc
ip netns exec hgnc nft add table inet hgn
ip netns exec hgnc nft add chain inet hgn input '{ type filter hook input priority 5; }'
ip netns exec hgnc nft add table netdev hgn
ip netns exec hgnc nft add chain netdev hgn ing '{ type filter hook ingress device lo priority 0; }'

setsid unshare -n sh -c 'echo $$ > /run/hgn_anon.pid; exec sleep infinity' </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do [ -s /run/hgn_anon.pid ] && break; sleep 0.1; done
nsenter -t "$(cat /run/hgn_anon.pid)" -n nft add table inet anon
nsenter -t "$(cat /run/hgn_anon.pid)" -n nft add chain inet anon output '{ type filter hook output priority 0; }'
stat -L -c "%n %i" /proc/1/ns/net /run/netns/hgnc "/proc/$(cat /run/hgn_anon.pid)/ns/net"
