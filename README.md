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

## Datos reales
1. VRPs (instantánea actual): `curl -L -o vrps.json https://console.rpki-client.org/rpki.json`
   (alternativa: `https://rpki-validator.ripe.net/json`). Si llega comprimido, `gunzip`.
2. Anuncios BGP del mismo día: descargar uno o varios `bview` de RIPE RIS, por ejemplo
   `https://data.ris.ripe.net/rrc00/AAAA.MM/bview.AAAAMMDD.HHMM.gz` (hay uno cada 8 h; revisa el listado del directorio).
3. Convertir a CSV (requiere `bgpdump`): `scripts/rib_to_csv.sh bview.*.gz > anuncios.csv`
4. Auditar: `python -m rpkiagent --vrps vrps.json --announcements anuncios.csv --out alertas.jsonl`
Nota: un `bview` de rrc00 produjo en 2023 unos 56 millones de líneas con `bgpdump -m` (unos 9 GB de texto);
el script las reduce a pares únicos (prefijo, origen) sin guardar el texto intermedio.
