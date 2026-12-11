"""Servicio compartido por la CLI y la interfaz gráfica.

Ejecuta la auditoría completa (carga, índice, regla R1, estadísticas) y ofrece
funciones para consultar los resultados: filtrar, ordenar, resumir, agrupar por AS
y exportar. No depende de ningún servidor ni de la consola.
"""
from __future__ import annotations

import csv
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from . import __version__
from .auditor import DEFAULT_CAPS, SEVERITY_ORDER, audit, coverage_stats, vrp_stats
from .loaders import (build_index, load_announcements_bgpdump,
                      load_announcements_csv, load_vrps)

Progress = Callable[[str, Optional[int], Optional[int]], None]


class AuditError(Exception):
    """Error de entrada o de formato que se puede explicar al usuario."""


def normalize_path(path: str) -> str:
    """Expande ~ y convierte rutas de Windows (C:\\...) a /mnt/c/... cuando se corre en WSL."""
    path = (path or "").strip().strip('"').strip("'")
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path)
    if m and os.name == "posix":
        if os.path.isdir(f"/mnt/{m.group(1).lower()}"):
            path = f"/mnt/{m.group(1).lower()}/" + m.group(2).replace("\\", "/")
        else:
            return path  # ruta de Windows que este sistema no puede traducir: se deja intacta
    return os.path.abspath(os.path.expanduser(path)) if path else path


def file_info(path: str) -> dict:
    st = os.stat(path)
    return {"path": path, "bytes": st.st_size,
            "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")}


def run_audit(vrps_path: str, announcements_path: str, fmt: str = "csv",
              caps: Optional[Dict[int, int]] = None,
              progress: Optional[Progress] = None):
    """Devuelve (hallazgos, metadatos). Lanza AuditError con un mensaje claro si algo falla."""
    caps = dict(caps or DEFAULT_CAPS)
    report: Progress = progress or (lambda stage, done=None, total=None: None)
    for label, path in (("VRPs", vrps_path), ("anuncios BGP", announcements_path)):
        if not path or not os.path.isfile(path):
            raise AuditError(f"No existe el archivo de {label}: {path!r}")
    if fmt not in ("csv", "bgpdump"):
        raise AuditError(f"Formato de anuncios desconocido: {fmt!r}")
    try:
        report("Leyendo VRPs", None, None)
        vrps = load_vrps(vrps_path)
        if not vrps:
            raise AuditError("El archivo de VRPs no contiene entradas válidas.")
        report("Leyendo anuncios BGP", None, None)
        loader = load_announcements_csv if fmt == "csv" else load_announcements_bgpdump
        announcements = loader(announcements_path)
    except (ValueError, OSError) as exc:
        raise AuditError(f"No se pudo leer el archivo: {exc}") from exc
    if not announcements:
        raise AuditError("No se leyó ningún anuncio BGP. Revisa que el formato elegido coincida con el archivo.")
    report("Indexando anuncios", None, None)
    index = build_index(announcements)
    ann_stats = {"anuncios_unicos": len(announcements),
                 "prefijos_distintos": len({a.prefix for a in announcements}),
                 "as_origen_distintos": len(index)}
    stats = vrp_stats(vrps, caps)
    findings = audit(vrps, index, caps=caps, progress=lambda d, t: report("Auditando ROAs", d, t))
    cov = coverage_stats(vrps, index, findings, caps)
    meta = {"tool_version": __version__,
            "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "inputs": {"vrps": file_info(vrps_path), "announcements": file_info(announcements_path)},
            "caps": caps, "vrp_stats": stats, "announcement_stats": ann_stats, "coverage": cov,
            "findings_by_severity": dict(Counter(f.severity for f in findings))}
    return findings, meta


# ---------------------------------------------------------------- resultados en disco

def load_results(path: str) -> Tuple[List[dict], Optional[dict], int]:
    """Lee un alertas.jsonl (y su .meta.json si existe). Devuelve (alertas, meta, líneas_inválidas)."""
    if not path or not os.path.isfile(path):
        raise AuditError(f"No existe el archivo: {path!r}")
    alerts: List[dict] = []
    bad = 0
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    a = json.loads(line)
                except ValueError:
                    bad += 1
                    continue
                v = a.get("vrp") if isinstance(a, dict) else None
                if (not isinstance(v, dict) or not all(k in v for k in ("prefix", "maxLength", "asn"))
                        or "severity" not in a or "/" not in str(v["prefix"])):
                    bad += 1
                    continue
                alerts.append(a)
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"No se pudo leer el archivo: {exc}") from exc
    if not alerts:
        raise AuditError("El archivo no contiene alertas de rpkiagent (se esperaba un JSONL con campos vrp y severity).")
    meta = None
    meta_path = path + ".meta.json"
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            meta = None
    return alerts, meta, bad


def save_results(alerts: List[dict], meta: Optional[dict], path: str) -> None:
    ts = (meta or {}).get("generated_utc") or datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(path, "w", encoding="utf-8") as fh:
        for a in alerts:
            fh.write(json.dumps(a if "timestamp" in a else {"timestamp": ts, **a}, ensure_ascii=False) + "\n")
    if meta is not None:
        with open(path + ".meta.json", "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------- consultas

def alert_family(a: dict) -> str:
    return "IPv6" if ":" in a["vrp"]["prefix"] else "IPv4"


def alert_delta(a: dict) -> int:
    return int(a["vrp"]["maxLength"]) - int(str(a["vrp"]["prefix"]).split("/")[1])


def filter_alerts(alerts: Iterable[dict], severities: Optional[Iterable[str]] = None,
                  family: Optional[str] = None, exact: Optional[bool] = None,
                  asn: Optional[int] = None, text: Optional[str] = None) -> List[dict]:
    sev = set(severities) if severities else None
    q = (text or "").strip().lower()
    out = []
    for a in alerts:
        v = a["vrp"]
        if sev is not None and a["severity"] not in sev:
            continue
        if family and alert_family(a) != family:
            continue
        if exact is not None and a.get("exact_prefix_announced") is not exact:
            continue
        if asn is not None and v["asn"] != asn:
            continue
        if q and q not in str(v["prefix"]).lower() and q not in f"as{v['asn']}":
            continue
        out.append(a)
    return out


ALERT_SORTS: Dict[str, Callable[[dict], object]] = {
    "severidad": lambda a: (SEVERITY_ORDER.get(a["severity"], -1), a.get("attackable_blocks") or 0),
    "bloques": lambda a: a.get("attackable_blocks") or 0,
    "expuestos": lambda a: a.get("exposed_subprefixes") or 0,
    "ampliacion": lambda a: alert_delta(a),
    "asn": lambda a: a["vrp"]["asn"],
    "prefijo": lambda a: (alert_family(a), a["vrp"]["prefix"]),
}


def sort_alerts(alerts: List[dict], key: str = "severidad", descending: bool = True) -> List[dict]:
    """Ordena por la clave dada. El desempate es estable: prefijo ascendente."""
    key = key if key in ALERT_SORTS else "severidad"
    tie = sorted(alerts, key=lambda a: (a["vrp"]["prefix"], a["vrp"]["asn"]))
    return sorted(tie, key=ALERT_SORTS[key], reverse=descending)


def summarize(alerts: List[dict], meta: Optional[dict]) -> dict:
    sev = Counter(a["severity"] for a in alerts)
    ex = Counter(a.get("exact_prefix_announced") for a in alerts)
    return {
        "total": len(alerts),
        "severidad": {k: sev.get(k, 0) for k in SEVERITY_ORDER},
        "familia": dict(Counter(alert_family(a) for a in alerts)),
        "exacto": {"si": ex.get(True, 0), "no": ex.get(False, 0),
                   "desconocido": len(alerts) - ex.get(True, 0) - ex.get(False, 0)},
        "diferencia": sorted([d, n] for d, n in Counter(alert_delta(a) for a in alerts).items()),
        "top_as": [[asn, n] for asn, n in Counter(a["vrp"]["asn"] for a in alerts).most_common(10)],
        "meta": meta,
    }


AS_SORTS = {"alertas", "alta", "media", "baja", "info", "exacto_si", "ipv6", "roas_sugeridas", "asn"}


def aggregate_by_as(alerts: Iterable[dict]) -> List[dict]:
    agg: Dict[int, dict] = {}
    for a in alerts:
        asn = a["vrp"]["asn"]
        r = agg.get(asn)
        if r is None:
            r = agg[asn] = {"asn": asn, "alertas": 0, "alta": 0, "media": 0, "baja": 0, "info": 0,
                            "exacto_si": 0, "ipv6": 0, "roas_sugeridas": 0}
        r["alertas"] += 1
        if a["severity"] in r:
            r[a["severity"]] += 1
        if a.get("exact_prefix_announced") is True:
            r["exacto_si"] += 1
        if ":" in a["vrp"]["prefix"]:
            r["ipv6"] += 1
        r["roas_sugeridas"] += len(a.get("suggested_roas") or [])
    return list(agg.values())


def sort_as_rows(rows: List[dict], key: str = "alertas", descending: bool = True) -> List[dict]:
    key = key if key in AS_SORTS else "alertas"
    tie = sorted(rows, key=lambda r: r["asn"])
    return sorted(tie, key=lambda r: r[key], reverse=descending)


# ---------------------------------------------------------------- exportación

CSV_COLUMNS = ["severidad", "prefijo", "maxLength", "asn", "bloques_atacables", "subprefijos_autorizados",
               "anunciados_por_el_titular", "no_anunciados", "prefijo_exacto_anunciado", "ejemplo_de_ataque",
               "alert_id"]


def _csv_line(row: List[object]) -> str:
    import io
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerow(row)
    return buf.getvalue()


def alerts_csv_lines(alerts: Iterable[dict]) -> Iterator[str]:
    yield _csv_line(CSV_COLUMNS)
    for a in alerts:
        v = a["vrp"]
        ex = a.get("exact_prefix_announced")
        yield _csv_line([a["severity"], v["prefix"], v["maxLength"], v["asn"], a.get("attackable_blocks", ""),
                         a.get("authorized_subprefixes", ""), a.get("announced_subprefixes", ""),
                         a.get("exposed_subprefixes", ""), "" if ex is None else ("si" if ex else "no"),
                         a.get("example_hijack") or "", a.get("alert_id", "")])


def roas_csv_lines(alerts: Iterable[dict]) -> Iterator[str]:
    """ROAs mínimas sugeridas (sin duplicados) para las alertas dadas. Son borradores."""
    yield _csv_line(["prefijo", "maxLength", "asn"])
    seen = set()
    for a in alerts:
        for r in a.get("suggested_roas") or []:
            key = (r["prefix"], r["maxLength"], r["asn"])
            if key not in seen:
                seen.add(key)
                yield _csv_line(list(key))


def jsonl_lines(alerts: Iterable[dict], meta: Optional[dict]) -> Iterator[str]:
    ts = (meta or {}).get("generated_utc") or datetime.now(timezone.utc).isoformat(timespec="seconds")
    for a in alerts:
        yield json.dumps(a if "timestamp" in a else {"timestamp": ts, **a}, ensure_ascii=False) + "\n"
