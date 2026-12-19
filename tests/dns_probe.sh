#!/system/bin/sh
# DNS probe: send a raw DNS A query over UDP and dump the reply in hex.
# Usage: dns_probe.sh <server-ip> <domain>
# No external tools: DNS packet is crafted with printf octal escapes, and the
# reply is captured with toybox nc -u -w and hex-dumped with od.
SERVER="${1:-223.5.5.5}"
HOST="${2:-sdk.beizi.biz}"

# Build DNS query: ID=0x1234, flags=0x0100, QDCOUNT=1, rest 0, then labels.
packet=""
append_octet() { packet="${packet}\\$(printf '%03o' "$1")"; }
append_octet 0x12; append_octet 0x34          # ID
append_octet 0x01; append_octet 0x00          # flags: RD
append_octet 0x00; append_octet 0x01          # QDCOUNT
append_octet 0; append_octet 0                # ANCOUNT
append_octet 0; append_octet 0                # NSCOUNT
append_octet 0; append_octet 0                # ARCOUNT
# QNAME labels
OLDIFS="$IFS"; IFS='.'
for label in $HOST; do
  len=${#label}
  append_octet "$len"
  i=0
  while [ $i -lt $len ]; do
    c=$(printf '%d' "'${label:$i:1}")
    append_octet "$c"
    i=$((i + 1))
  done
done
IFS="$OLDIFS"
append_octet 0                                 # root label
append_octet 0; append_octet 1                 # QTYPE=A
append_octet 0; append_octet 1                 # QCLASS=IN

printf "%b" "$packet" | nc -u -w 3 "$SERVER" 53 2>/dev/null | od -An -tx1 -v
