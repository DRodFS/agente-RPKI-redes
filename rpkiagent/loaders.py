"""Lectura de VRPs y de anuncios BGP desde archivos.

VRPs: JSON de Routinator (`routinator vrps --format json`) o de rpki-client.
Anuncios: CSV (prefix,origin_asn) o salida de `bgpdump -m` (formato una línea por ruta).
"""
from __future__ import annotations

import csv
import ipaddress
import json
import logging
from collections import defaultdict
from typing import Dict, Iterable, List, Set

from .models import Announcement, Network, VRP

log = logging.getLogger(__name__)


def parse_asn(value) -> int:
    if isinstance(value, int):
        return value
    s = str(value).strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    return int(s)


def load_vrps(path: str) -> List[VRP]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        if "roas" not in data:
            raise ValueError(f"El JSON no tiene la clave 'roas' (claves encontradas: {sorted(data)})")
        entries = data["roas"]
    else:
        entries = data
    unique: Dict[tuple, VRP] = {}
    skipped = 0
    for e in entries:
        try:
            net = ipaddress.ip_network(e["prefix"], strict=True)
            ml = int(e.get("maxLength", e.get("maxlen", net.prefixlen)))
            if not (net.prefixlen <= ml <= net.max_prefixlen):
                raise ValueError("maxLength fuera de rango")
            vrp = VRP(net, ml, parse_asn(e["asn"]), str(e.get("ta", "")))
            unique.setdefault((vrp.prefix, vrp.max_length, vrp.asn), vrp)
        except (KeyError, ValueError, TypeError) as exc:
            skipped += 1
            log.warning("VRP ignorado (%s): %r", exc, e)
    if skipped:
        log.warning("%d VRPs ignorados por formato inválido", skipped)
    return list(unique.values())


def load_announcements_csv(path: str) -> List[Announcement]:
    seen: Set[tuple] = set()
    out: List[Announcement] = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if len(row) < 2 or row[0].strip().startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(row[0].strip(), strict=True)
                origin = parse_asn(row[1])
            except ValueError:
                continue  # encabezado o línea inválida
            if (net, origin) not in seen:
                seen.add((net, origin))
                out.append(Announcement(net, origin))
    return out


def load_announcements_bgpdump(path: str) -> List[Announcement]:
    """Formato `bgpdump -m`: TABLE_DUMP2|ts|B|peer_ip|peer_as|prefijo|as_path|..."""
    seen: Set[tuple] = set()
    out: List[Announcement] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            f = line.rstrip("\n").split("|")
            if len(f) < 7:
                continue
            path_tokens = f[6].split()
            if not path_tokens or "{" in path_tokens[-1]:
                continue  # sin ruta o origen AS_SET: ambiguo, se omite
            try:
                net = ipaddress.ip_network(f[5], strict=True)
                origin = parse_asn(path_tokens[-1])
            except ValueError:
                continue
            if (net, origin) not in seen:
                seen.add((net, origin))
                out.append(Announcement(net, origin))
    return out


def build_index(announcements: Iterable[Announcement]) -> Dict[int, Set[Network]]:
    """origin ASN -> conjunto de prefijos que ese AS anuncia."""
    index: Dict[int, Set[Network]] = defaultdict(set)
    for a in announcements:
        index[a.origin].add(a.prefix)
    return index
