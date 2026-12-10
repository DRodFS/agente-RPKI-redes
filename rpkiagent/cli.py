from __future__ import annotations

import argparse
import logging
import sys

from .alerts import render_summary, render_text, write_jsonl
from .auditor import SEVERITY_ORDER, audit
from .loaders import (build_index, load_announcements_bgpdump,
                      load_announcements_csv, load_vrps)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rpkiagent", description="Audita ROAs de RPKI (regla R1: maxLength).")
    p.add_argument("--vrps", required=True, help="JSON de VRPs (Routinator o rpki-client)")
    p.add_argument("--announcements", required=True, help="Anuncios BGP observados")
    p.add_argument("--format", choices=["csv", "bgpdump"], default="csv", help="Formato de los anuncios")
    p.add_argument("--out", help="Archivo JSONL de salida con las alertas")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="baja")
    p.add_argument("--cap-v4", type=int, default=24)
    p.add_argument("--cap-v6", type=int, default=48)
    p.add_argument("--max-print", type=int, default=20, help="Máximo de alertas a imprimir")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    vrps = load_vrps(args.vrps)
    loader = load_announcements_csv if args.format == "csv" else load_announcements_bgpdump
    index = build_index(loader(args.announcements))

    findings = audit(vrps, index, caps={4: args.cap_v4, 6: args.cap_v6})
    findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]

    print(render_summary(findings, len(vrps)))
    for f in findings[: args.max_print]:
        print(render_text(f))
    if len(findings) > args.max_print:
        print(f"... {len(findings) - args.max_print} alertas más (ver --out)")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            write_jsonl(findings, fh)
        print(f"Alertas escritas en {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
