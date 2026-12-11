from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .alerts import render_summary, render_text, write_jsonl
from .auditor import SEVERITY_ORDER, audit, coverage_stats, vrp_stats
from .loaders import (build_index, load_announcements_bgpdump,
                      load_announcements_csv, load_vrps)


def _file_info(path: str) -> dict:
    st = os.stat(path)
    return {"path": path, "bytes": st.st_size,
            "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rpkiagent", description="Audita ROAs de RPKI (regla R1: maxLength).")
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
    vrps = load_vrps(args.vrps)
    if not vrps:
        print("No se cargó ninguna VRP: revisa el archivo --vrps.", file=sys.stderr)
        return 1
    loader = load_announcements_csv if args.format == "csv" else load_announcements_bgpdump
    announcements = loader(args.announcements)
    index = build_index(announcements)
    ann_stats = {"anuncios_unicos": len(announcements),
                 "prefijos_distintos": len({a.prefix for a in announcements}),
                 "as_origen_distintos": len(index)}
    print(f"Anuncios: {ann_stats['anuncios_unicos']} pares (prefijo, origen) | "
          f"{ann_stats['prefijos_distintos']} prefijos | {ann_stats['as_origen_distintos']} AS de origen")

    caps = {4: args.cap_v4, 6: args.cap_v6}
    stats = vrp_stats(vrps, caps)
    all_findings = audit(vrps, index, caps=caps)
    findings = [f for f in all_findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]

    cov = coverage_stats(vrps, index, all_findings, caps)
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
        meta = {"tool_version": __version__, "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "inputs": {"vrps": _file_info(args.vrps), "announcements": _file_info(args.announcements)},
                "caps": caps, "vrp_stats": stats, "announcement_stats": ann_stats, "coverage": cov,
                "findings_by_severity": dict(Counter(f.severity for f in all_findings))}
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
