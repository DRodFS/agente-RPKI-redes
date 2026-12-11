from __future__ import annotations

import argparse
import json
import logging
import sys

from .alerts import render_summary, render_text, write_jsonl
from .auditor import SEVERITY_ORDER
from .service import AuditError, run_audit


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rpkiagent", description="Audita ROAs de RPKI (regla R1: maxLength). "
                                "Para la interfaz gráfica: python -m rpkiagent.gui")
    p.add_argument("--vrps", required=True, help="JSON de VRPs (Routinator o rpki-client)")
    p.add_argument("--announcements", required=True, help="Anuncios BGP observados")
    p.add_argument("--format", choices=["csv", "bgpdump"], default="csv", help="Formato de los anuncios")
    p.add_argument("--out", help="Archivo JSONL de salida con las alertas (escribe también OUT.meta.json)")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info")
    p.add_argument("--cap-v4", type=int, default=24)
    p.add_argument("--cap-v6", type=int, default=48)
    p.add_argument("--stats-out", help="Archivo JSON con las estadísticas de la corrida")
    p.add_argument("--max-print", type=int, default=20, help="Máximo de alertas a imprimir")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    caps = {4: args.cap_v4, 6: args.cap_v6}
    try:
        all_findings, meta = run_audit(args.vrps, args.announcements, args.format, caps)
    except AuditError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    ann_stats, stats, cov = meta["announcement_stats"], meta["vrp_stats"], meta["coverage"]
    findings = [f for f in all_findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]

    print(f"Anuncios: {ann_stats['anuncios_unicos']} pares (prefijo, origen) | "
          f"{ann_stats['prefijos_distintos']} prefijos | {ann_stats['as_origen_distintos']} AS de origen")
    print(render_summary(all_findings, stats))
    print(f"Vista de BGP: {cov['fraccion_prefijo_exacto_anunciado']:.1%} de las VRPs (sin AS0) tienen su "
          f"prefijo exacto anunciado por su AS")
    if cov["fraccion_prefijo_exacto_anunciado"] < 0.5:
        print("ADVERTENCIA: la vista de BGP parece incompleta; la exposición está sobreestimada.", file=sys.stderr)
    for f in findings[: args.max_print]:
        print(render_text(f))
    if len(findings) > args.max_print:
        print(f"... {len(findings) - args.max_print} alertas más (ver --out)")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            write_jsonl(findings, fh)
        with open(args.out + ".meta.json", "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2, ensure_ascii=False)
        print(f"Alertas escritas en {args.out} (metadatos en {args.out}.meta.json)")
    if args.stats_out:
        with open(args.stats_out, "w", encoding="utf-8") as fh:
            json.dump(stats, fh, indent=2, ensure_ascii=False)
        print(f"Estadísticas escritas en {args.stats_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
