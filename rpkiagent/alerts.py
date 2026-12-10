"""Emisión de alertas: JSON Lines (para máquinas) y texto (para operadores)."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import IO, List

from .auditor import Finding


def write_jsonl(findings: List[Finding], fh: IO[str]) -> None:
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for f in findings:
        fh.write(json.dumps({"timestamp": ts, **f.to_dict()}, ensure_ascii=False) + "\n")


def render_text(f: Finding) -> str:
    v = f.vrp
    lines = [
        f"[{f.severity.upper()}] {f.rule} {f.alert_id}: ROA {v['prefix']} maxLength {v['maxLength']} AS{v['asn']}",
        f"  Subprefijos autorizados: {f.authorized_subprefixes} | anunciados por el titular: "
        f"{f.announced_subprefixes} | expuestos: {f.exposed_subprefixes} ({f.exposed_ratio:.1%})",
    ]
    if f.example_hijack:
        lines.append(f"  Ejemplo de ataque: anunciar {f.example_hijack} con ruta <AS_ATACANTE> {v['asn']} "
                     f"-> ROV lo marcaría Valid.")
    lines.append(f"  Recomendación: reemplazar por {len(f.suggested_roas)} ROA mínima(s) "
                 f"(revisión humana antes de publicar).")
    return "\n".join(lines)


def render_summary(findings: List[Finding], total_vrps: int) -> str:
    c = Counter(f.severity for f in findings)
    return (f"VRPs auditadas: {total_vrps} | con hallazgos: {len(findings)} "
            f"(alta: {c['alta']}, media: {c['media']}, baja: {c['baja']})")
