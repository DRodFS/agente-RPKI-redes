# rpkiagent: auditor de ROAs (regla R1, maxLength explotable)

Primer módulo del agente del proyecto de Redes de Computadores. Solo biblioteca estándar de Python (3.9+).

## Qué hace
Para cada VRP (prefijo, maxLength, AS) calcula cuántos subprefijos autoriza y cuántos de ellos el titular
**no** anuncia. Esos subprefijos permiten un *forged-origin subprefix hijack* (Gilad et al., 2017; RFC 9319).
Emite alertas en texto y JSONL, con un ejemplo de ataque y un borrador de ROAs mínimas.

## Uso
    python -m rpkiagent --vrps data/sample_vrps.json --announcements data/sample_announcements.csv --out alerts.jsonl
    python -m unittest discover -s tests -v

Entradas reales (requieren red, hágalo fuera del sandbox):
- VRPs: `routinator vrps --format json > vrps.json` (también acepta JSON de rpki-client).
- Anuncios: CSV `prefix,origin_asn`, o RIB de RIPE RIS / RouteViews convertida con `bgpdump -m` (`--format bgpdump`).

## Decisiones y límites
- Solo se cuentan subprefijos hasta /24 (IPv4) y /48 (IPv6) (`--cap-v4`, `--cap-v6`): lo más específico suele filtrarse.
- "Anunciado" se toma de los datos de entrada. Con una sola vista de BGP se sobreestima la exposición:
  usa la unión de varios colectores y varias fechas.
- La severidad (fracción expuesta ≥ 99 % alta, ≥ 50 % media) es una heurística; los umbrales se calibran en la metodología.
- No cubre un ROA cuyo prefijo exacto no se anuncia, ni las reglas R2 a R4 del paper.
- El agente solo lee y propone; nunca publica ROAs.
