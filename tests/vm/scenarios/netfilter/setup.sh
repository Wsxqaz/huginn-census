# The operator loads nfnetlink_hook (huginn never does), then an nft inet chain hooks input.
modprobe nfnetlink_hook
nft add table inet hgn
nft add chain inet hgn input '{ type filter hook input priority 0; }'
