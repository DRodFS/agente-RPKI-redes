"""Regla R1: ROA con maxLength explotable (Gilad et al., 2017; RFC 9319).

Una VRP (P, maxLength M, AS A) autoriza a A a originar cualquier subprefijo de P
con longitud entre len(P)+1 y M. Si A no anuncia alguno de esos subprefijos, un
atacante puede anunciarlo con A como origen falsificado: ROV lo marca Valid y,
por prefijo más largo, atrae el tráfico (forged-origin subprefix hijack).

Solo se cuentan subprefijos hasta `cap` (/24 en IPv4, /48 en IPv6), porque
prefijos más específicos suelen filtrarse y no se propagan.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .models import Network, VRP

DEFAULT_CAPS = {4: 24, 6: 48}
SEVERITY_ORDER = {"baja": 0, "media": 1, "alta": 2}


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
    example_hijack: Optional[str]
    suggested_roas: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def classify(ratio: float, high: float = 0.99, medium: float = 0.5) -> str:
    """Heurística de severidad según la fracción expuesta. Umbrales a calibrar."""
    if ratio >= high:
        return "alta"
    if ratio >= medium:
        return "media"
    return "baja"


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


def audit(vrps: List[VRP], index: Dict[int, Set[Network]],
          caps: Optional[Dict[int, int]] = None,
          high: float = 0.99, medium: float = 0.5) -> List[Finding]:
    caps = caps or DEFAULT_CAPS
    findings: List[Finding] = []
    for v in vrps:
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
        ratio = exposed / authorized
        example = first_exposed(v.prefix, eff, announced)
        suggested = [{"prefix": str(v.prefix), "maxLength": plen, "asn": v.asn}]
        suggested += [{"prefix": str(n), "maxLength": n.prefixlen, "asn": v.asn}
                      for n in sorted(announced, key=lambda n: (n.prefixlen, int(n.network_address)))]
        findings.append(Finding(
            rule="R1", alert_id=alert_id(v), severity=classify(ratio, high, medium),
            vrp={"prefix": str(v.prefix), "maxLength": v.max_length, "asn": v.asn, "ta": v.ta},
            effective_max_length=eff, authorized_subprefixes=authorized,
            announced_subprefixes=len(announced), exposed_subprefixes=exposed,
            exposed_ratio=round(ratio, 4),
            example_hijack=str(example) if example else None,
            suggested_roas=suggested,
        ))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], -f.exposed_subprefixes))
    return findings
