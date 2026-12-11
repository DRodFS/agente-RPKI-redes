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
    e = f.effective_max_length
    lines = [
        f"[{f.severity.upper()}] {f.rule} {f.alert_id}: ROA {v['prefix']} maxLength {v['maxLength']} AS{v['asn']}",
        f"  Subprefijos autorizados: {f.authorized_subprefixes} | anunciados por el titular: "
        f"{f.announced_subprefixes} | no anunciados: {f.exposed_subprefixes} ({f.exposed_ratio:.1%})",
        f"  Bloques /{e} atacables: {f.attackable_blocks} ({f.attackable_ratio:.1%})",
    ]
    if f.example_hijack:
        lines.append(f"  Ejemplo de ataque: anunciar {f.example_hijack} con ruta <AS_ATACANTE> {v['asn']} "
                     f"-> ROV lo marcaría Valid y captaría tráfico.")
    else:
        lines.append(f"  Sin captura de tráfico posible: todos los bloques /{e} están anunciados; la ROA no es mínima.")
    lines.append(f"  Recomendación: reemplazar por {len(f.suggested_roas)} ROA mínima(s) "
                 f"(revisión humana antes de publicar).")
    return "\n".join(lines)


def render_summary(findings: List[Finding], stats: dict) -> str:
    c = Counter(f.severity for f in findings)
    return (f"VRPs: {stats['vrps_total']} | AS0 omitidas: {stats['vrps_as0_omitidas']} | "
            f"con maxLength laxo: {stats['vrps_maxlength_laxo']} | con hallazgos: {len(findings)} "
            f"(alta: {c['alta']}, media: {c['media']}, baja: {c['baja']}, info: {c['info']})")
