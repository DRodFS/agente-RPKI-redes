from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class VRP:
    """Validated ROA Payload: (prefijo, maxLength, AS de origen)."""
    prefix: Network
    max_length: int
    asn: int
    ta: str = ""


@dataclass(frozen=True)
class Announcement:
    """Anuncio BGP observado: prefijo y AS de origen."""
    prefix: Network
    origin: int
