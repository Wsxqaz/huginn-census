# Uprobes on TLS plaintext, through bpftrace's perf events:
# - SSL_write in the system's libssl;
# - SSL_read in a copy of libssl, which is then replaced the way a package
#   upgrade replaces a library (a new file renamed over it). The probe stays
#   on the old file, which nothing maps and nothing can map again.
lib=$(ldconfig -p | awk '/libssl\.so\.3 /{print $NF; exit}')
test -n "$lib"
mkdir -p /opt/hgn && cp "$lib" /opt/hgn/libssl.so.3
setsid bpftrace -e 'uprobe:libssl:SSL_write { }' </dev/null >/run/hgn_bpftrace.log 2>&1 &
setsid bpftrace -e 'uprobe:/opt/hgn/libssl.so.3:SSL_read { }' </dev/null >/run/hgn_bpftrace2.log 2>&1 &
for _ in $(seq 150); do grep -qE "Attach(ing|ed)" /run/hgn_bpftrace.log && grep -qE "Attach(ing|ed)" /run/hgn_bpftrace2.log && break; sleep 0.2; done
cat /run/hgn_bpftrace.log /run/hgn_bpftrace2.log
grep -qE "Attach(ing|ed)" /run/hgn_bpftrace2.log
cp "$lib" /opt/hgn/libssl.so.3.new && mv /opt/hgn/libssl.so.3.new /opt/hgn/libssl.so.3
