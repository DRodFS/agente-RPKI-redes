"""Regla R1: ROA con maxLength explotable (Gilad et al., 2017; RFC 9319).

Una VRP (P, maxLength M, AS A) autoriza a A a originar cualquier subprefijo de P
con longitud entre len(P)+1 y M. Si A no anuncia alguno de esos subprefijos, la ROA
no es mínima. Un atacante solo captura tráfico con un subprefijo falsificado en las
direcciones que ningún anuncio de A cubre con un prefijo más específico (prefijo más
largo gana). El caso más favorable es la longitud efectiva E: los "bloques atacables"
son los bloques de longitud E dentro de P que A no anuncia.

Solo se cuentan longitudes hasta `cap` (/24 en IPv4, /48 en IPv6), porque prefijos más
específicos suelen filtrarse. Las VRP con AS 0 se omiten: declaran que el prefijo no
debe enrutarse y no sirven para falsificar un origen.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from .models import Network, VRP

DEFAULT_CAPS = {4: 24, 6: 48}
SEVERITY_ORDER = {"info": 0, "baja": 1, "media": 2, "alta": 3}


@dataclass
class Finding:
    rule: str
    alert_id: str
    severity: str
    vrp: dict
    effective_max_length: int
    authorized_subprefixes: int
    announced_subprefixes: int
    exposed_subprefixes: int
    exposed_ratio: float
    attackable_blocks: int
    attackable_ratio: float
    exact_prefix_announced: bool
    example_hijack: Optional[str]
    suggested_roas: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def classify(attackable_blocks: int, high: int = 256, medium: int = 16) -> str:
    """Severidad según los bloques atacables (heurística; umbrales a calibrar).
    info = ROA no mínima pero sin captura de tráfico posible."""
    if attackable_blocks >= high:
        return "alta"
    if attackable_blocks >= medium:
        return "media"
    if attackable_blocks >= 1:
        return "baja"
    return "info"


def authorized_count(prefix_len: int, eff_max: int) -> int:
    """Subprefijos propios autorizados (longitudes len+1..eff): suma 2^k, k=1..d."""
    d = eff_max - prefix_len
    return (1 << (d + 1)) - 2 if d > 0 else 0


def first_exposed(prefix: Network, eff_max: int, announced: Set[Network],
                  limit: int = 1_000_000) -> Optional[Network]:
    """Primer subprefijo autorizado y no anunciado, empezando por el más específico."""
    seen = 0
    for length in range(eff_max, prefix.prefixlen, -1):
        for sub in prefix.subnets(new_prefix=length):
            if sub not in announced:
                return sub
            seen += 1
            if seen >= limit:
                return None
    return None


def alert_id(vrp: VRP) -> str:
    raw = f"R1|{vrp.prefix}|{vrp.max_length}|{vrp.asn}"
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def vrp_stats(vrps: List[VRP], caps: Optional[Dict[int, int]] = None) -> dict:
    """Denominadores para interpretar las alertas."""
    caps = caps or DEFAULT_CAPS
    as0 = sum(1 for v in vrps if v.asn == 0)
    loose = sum(1 for v in vrps if v.asn != 0
                and min(v.max_length, caps[v.prefix.version]) > v.prefix.prefixlen)
    return {"vrps_total": len(vrps), "vrps_as0_omitidas": as0, "vrps_maxlength_laxo": loose}


def audit(vrps: List[VRP], index: Dict[int, Set[Network]],
          caps: Optional[Dict[int, int]] = None,
          high_blocks: int = 256, medium_blocks: int = 16,
          progress: Optional[Callable[[int, int], None]] = None) -> List[Finding]:
    caps = caps or DEFAULT_CAPS
    findings: List[Finding] = []
    total = len(vrps)
    for i, v in enumerate(vrps):
        if progress is not None and i % 20000 == 0:
            progress(i, total)
        if v.asn == 0:
            continue  # ROA AS0: "no enrutar"; no hay origen que falsificar
        plen = v.prefix.prefixlen
        eff = min(v.max_length, caps[v.prefix.version])
        if eff <= plen:
            continue  # ROA mínima (o sin subprefijos alcanzables): nada que auditar
        authorized = authorized_count(plen, eff)
        announced = {
            n for n in index.get(v.asn, ())
            if n.version == v.prefix.version and plen < n.prefixlen <= eff
            and n.subnet_of(v.prefix)
        }
        exposed = authorized - len(announced)
        if exposed <= 0:
            continue  # maxLength usado para compactar: todos los subprefijos se anuncian
        at_eff = sum(1 for n in announced if n.prefixlen == eff)
        total_blocks = 1 << (eff - plen)
        attackable = total_blocks - at_eff
        ratio = exposed / authorized
        example = first_exposed(v.prefix, eff, announced) if attackable > 0 else None
        suggested = [{"prefix": str(v.prefix), "maxLength": plen, "asn": v.asn}]
        suggested += [{"prefix": str(n), "maxLength": n.prefixlen, "asn": v.asn}
                      for n in sorted(announced, key=lambda n: (n.prefixlen, int(n.network_address)))]
        findings.append(Finding(
            rule="R1", alert_id=alert_id(v), severity=classify(attackable, high_blocks, medium_blocks),
            vrp={"prefix": str(v.prefix), "maxLength": v.max_length, "asn": v.asn, "ta": v.ta},
            effective_max_length=eff, authorized_subprefixes=authorized,
            announced_subprefixes=len(announced), exposed_subprefixes=exposed,
            exposed_ratio=round(ratio, 4),
            attackable_blocks=attackable, attackable_ratio=round(attackable / total_blocks, 4),
            exact_prefix_announced=v.prefix in index.get(v.asn, ()),
            example_hijack=str(example) if example else None,
            suggested_roas=suggested,
        ))
    if progress is not None:
        progress(total, total)
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], -f.attackable_blocks))
    return findings


def coverage_stats(vrps: List[VRP], index: Dict[int, Set[Network]],
                   findings: List[Finding], caps: Optional[Dict[int, int]] = None) -> dict:
    """Indicadores de calidad de la vista de BGP y cifras de E1 (excluye VRPs con AS0)."""
    caps = caps or DEFAULT_CAPS
    considered = [v for v in vrps if v.asn != 0]
    exact = sum(1 for v in considered if v.prefix in index.get(v.asn, ()))
    loose = sum(1 for v in considered
                if min(v.max_length, caps[v.prefix.version]) > v.prefix.prefixlen)
    n = len(considered)
    return {
        "vrps_total": len(vrps),
        "vrps_as0_omitidas": len(vrps) - n,
        "vrps_consideradas": n,
        "vrps_con_prefijo_exacto_anunciado": exact,
        "fraccion_prefijo_exacto_anunciado": round(exact / n, 4) if n else 0.0,
        "vrps_con_maxlength_alcanzable": loose,
        "vrps_con_alerta": len(findings),
        "fraccion_alertas_sobre_maxlength": round(len(findings) / loose, 4) if loose else 0.0,
        "alertas_con_prefijo_exacto_anunciado": sum(1 for f in findings if f.exact_prefix_announced),
        "severidades": {k: sum(1 for f in findings if f.severity == k) for k in SEVERITY_ORDER},
    }
