#!/usr/bin/env bash
# Convierte uno o más volcados MRT (bview de RIPE RIS o RIB de RouteViews) al CSV
# "prefix,origin_asn" que lee rpkiagent. Requiere bgpdump.
# Uso: scripts/rib_to_csv.sh bview.20261211.0000.gz [otro.gz ...] > anuncios.csv
set -euo pipefail
[ $# -ge 1 ] || { echo "Uso: $0 volcado.gz [volcado2.gz ...] > anuncios.csv" >&2; exit 1; }
echo "prefix,origin_asn"
for f in "$@"; do
  bgpdump -m "$f"
done | awk -F'|' 'NF >= 7 && $7 !~ /[{]/ { n = split($7, a, " "); if (n > 0) print $6 "," a[n] }' | LC_ALL=C sort -u
