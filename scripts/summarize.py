#!/usr/bin/env python3
"""Resume un archivo de alertas JSONL de rpkiagent.
Uso: python3 scripts/summarize.py alertas.jsonl [--total-vrps N]
(N es el número de "VRPs auditadas" que imprime rpkiagent, para calcular porcentajes.)
"""
import argparse
import json
from collections import Counter

ap = argparse.ArgumentParser()
ap.add_argument("jsonl")
ap.add_argument("--total-vrps", type=int)
args = ap.parse_args()

rows = [json.loads(line) for line in open(args.jsonl, encoding="utf-8")]
n = len(rows)
print(f"Alertas: {n}" + (f" ({n / args.total_vrps:.1%} de {args.total_vrps} VRPs)" if args.total_vrps else ""))
print("Por severidad:", dict(Counter(r["severity"] for r in rows)))
print("Por familia:", dict(Counter("IPv6" if ":" in r["vrp"]["prefix"] else "IPv4" for r in rows)))
print("Prefijo exacto anunciado por el titular:", dict(Counter(r.get("exact_prefix_announced") for r in rows)))
delta = Counter(r["vrp"]["maxLength"] - int(r["vrp"]["prefix"].split("/")[1]) for r in rows)
print("maxLength - longitud (top 8):", delta.most_common(8))
print("AS con más alertas (top 10):", Counter(r["vrp"]["asn"] for r in rows).most_common(10))
