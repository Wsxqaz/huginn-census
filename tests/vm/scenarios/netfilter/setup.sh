# The operator loads nfnetlink_hook (huginn never does). Two tables each hook input:
# a firewall chain and a second chain beside it, which must stay a separate hook.
modprobe nfnetlink_hook
nft add table inet hgn
nft add chain inet hgn input '{ type filter hook input priority 0; }'
nft add table inet rogue
nft add chain inet rogue input '{ type filter hook input priority -10; }'
# Per-device hooks: ingress and egress chains on lo.
nft add table netdev hgn
nft add chain netdev hgn ing '{ type filter hook ingress device lo priority 0; }'
nft add chain netdev hgn egr '{ type filter hook egress device lo priority 0; }'
