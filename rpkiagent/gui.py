"""Interfaz gráfica local de rpkiagent.

Levanta un servidor HTTP que escucha solo en 127.0.0.1 y sirve una página web (carpeta web/).
Solo usa la biblioteca estándar. Los datos nunca salen del computador.

Uso:  python -m rpkiagent.gui            (abre http://127.0.0.1:8765)
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
import time
import traceback
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__, service
from .auditor import SEVERITY_ORDER

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_BODY = 1_000_000
LS_SCAN_LIMIT = 5000
LS_SHOW_LIMIT = 3000
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


class ApiError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ------------------------------------------------------------------ estado de la aplicación

class AppState:
    """Un único espacio de trabajo: el último resultado cargado y el trabajo en curso."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.state = "idle"          # idle | running | done | error
        self.stage = ""
        self.done: Optional[int] = None
        self.total: Optional[int] = None
        self.started: Optional[float] = None
        self.finished: Optional[float] = None
        self.error: Optional[str] = None
        self.warning: Optional[str] = None
        self.source: Optional[str] = None
        self.saved_to: Optional[str] = None
        self.alerts: Optional[List[dict]] = None
        self.meta: Optional[dict] = None
        self.by_id: Dict[str, dict] = {}
        self.as_rows: List[dict] = []
        self.generation = 0

    # -- trabajos
    def _begin(self, stage: str, source: str) -> None:
        with self.lock:
            if self.state == "running":
                raise ApiError("Ya hay un trabajo en curso. Espera a que termine.", 409)
            self.state, self.stage, self.done, self.total = "running", stage, None, None
            self.started, self.finished = time.time(), None
            self.error = self.warning = self.saved_to = None
            self.source = source

    def _progress(self, stage: str, done: Optional[int] = None, total: Optional[int] = None) -> None:
        self.stage, self.done, self.total = stage, done, total

    def _set_results(self, alerts: List[dict], meta: Optional[dict]) -> None:
        by_id = {a["alert_id"]: a for a in alerts if "alert_id" in a}
        rows = service.aggregate_by_as(alerts)
        with self.lock:
            self.alerts, self.meta, self.by_id, self.as_rows = alerts, meta, by_id, rows
            self.generation += 1

    def _finish(self, error: Optional[str] = None) -> None:
        with self.lock:
            self.state = "error" if error else "done"
            self.error = error
            self.finished = time.time()

    def start_run(self, vrps: str, announcements: str, fmt: str, caps: Dict[int, int], save: bool) -> None:
        self._begin("Preparando", "auditoría")
        threading.Thread(target=self._run, args=(vrps, announcements, fmt, caps, save), daemon=True).start()

    def _run(self, vrps, announcements, fmt, caps, save) -> None:
        try:
            findings, meta = service.run_audit(vrps, announcements, fmt, caps, progress=self._progress)
            alerts = [f.to_dict() for f in findings]
            self._progress("Guardando y preparando la vista", None, None)
            if save:
                stamp = datetime.now().strftime("%Y%m%d_%H%M")
                path = os.path.join(os.path.dirname(announcements), f"alertas_{stamp}.jsonl")
                try:
                    service.save_results(alerts, meta, path)
                    self.saved_to = path
                except OSError as exc:
                    self.warning = f"No se pudo guardar los resultados en disco: {exc}"
            self._set_results(alerts, meta)
            self._finish()
        except service.AuditError as exc:
            self._finish(str(exc))
        except MemoryError:
            self._finish("Se agotó la memoria. Cierra otros programas o usa un subconjunto de los datos.")
        except Exception as exc:  # pragma: no cover - red de seguridad
            traceback.print_exc()
            self._finish(f"Error inesperado: {exc}")

    def start_open(self, path: str) -> None:
        self._begin("Leyendo resultados guardados", "archivo")
        threading.Thread(target=self._open, args=(path,), daemon=True).start()

    def _open(self, path: str) -> None:
        try:
            alerts, meta, bad = service.load_results(path)
            if bad:
                self.warning = f"Se ignoraron {bad} líneas que no eran alertas válidas."
            if meta is None:
                extra = "No se encontró el archivo .meta.json: los indicadores de cobertura no están disponibles."
                self.warning = f"{self.warning} {extra}" if self.warning else extra
            self._set_results(alerts, meta)
            self._finish()
        except service.AuditError as exc:
            self._finish(str(exc))
        except Exception as exc:  # pragma: no cover
            traceback.print_exc()
            self._finish(f"Error inesperado: {exc}")

    def status(self) -> dict:
        with self.lock:
            end = self.finished if self.finished else time.time()
            return {"state": self.state, "stage": self.stage, "done": self.done, "total": self.total,
                    "elapsed": round(end - self.started, 1) if self.started else None,
                    "error": self.error, "warning": self.warning, "source": self.source,
                    "saved_to": self.saved_to, "has_results": self.alerts is not None,
                    "total_alerts": len(self.alerts) if self.alerts is not None else 0,
                    "generation": self.generation}

    def require_results(self) -> List[dict]:
        with self.lock:
            if self.alerts is None:
                raise ApiError("Aún no hay resultados. Ejecuta una auditoría o abre un archivo de alertas.", 409)
            return self.alerts


# ------------------------------------------------------------------ utilidades de la API

def _q1(q: Dict[str, List[str]], name: str, default: str = "") -> str:
    return (q.get(name) or [default])[0]


def _int(q, name: str, default: int, lo: int, hi: int) -> int:
    raw = _q1(q, name, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        raise ApiError(f"El parámetro {name} debe ser un número entero.")


def parse_asn(raw: str) -> int:
    s = raw.strip().upper()
    s = s[2:] if s.startswith("AS") else s
    if not s.isdigit():
        raise ApiError("El AS debe ser un número, por ejemplo 64500 o AS64500.")
    return int(s)


def parse_filters(q) -> dict:
    sev_raw = [s for s in _q1(q, "severidad").split(",") if s]
    bad = [s for s in sev_raw if s not in SEVERITY_ORDER]
    if bad:
        raise ApiError(f"Severidad desconocida: {bad[0]}")
    family = _q1(q, "familia") or None
    if family not in (None, "IPv4", "IPv6"):
        raise ApiError("La familia debe ser IPv4 o IPv6.")
    exact_raw = _q1(q, "exacto")
    if exact_raw not in ("", "si", "no"):
        raise ApiError("El filtro de prefijo exacto debe ser si o no.")
    asn_raw = _q1(q, "asn")
    return {"severities": sev_raw or None, "family": family,
            "exact": None if not exact_raw else exact_raw == "si",
            "asn": parse_asn(asn_raw) if asn_raw else None, "text": _q1(q, "q") or None}


SLIM_KEYS = ("alert_id", "severity", "attackable_blocks", "exposed_subprefixes", "authorized_subprefixes",
             "announced_subprefixes", "exact_prefix_announced", "effective_max_length")


def slim(a: dict) -> dict:
    out = {k: a.get(k) for k in SLIM_KEYS}
    out["vrp"] = a["vrp"]
    return out


def paginate(items: List[dict], q, default_size: int = 50) -> dict:
    size = _int(q, "tam", default_size, 10, 200)
    pages = max(1, -(-len(items) // size))
    page = _int(q, "pagina", 1, 1, pages)
    return {"total": len(items), "page": page, "pages": pages, "size": size,
            "items": items[(page - 1) * size: page * size]}


# ------------------------------------------------------------------ rutas

def api_status(h, q):
    h.send_json(h.state.status())


def api_run(h, q):
    body = h.read_json()
    vrps = service.normalize_path(str(body.get("vrps", "")))
    ann = service.normalize_path(str(body.get("announcements", "")))
    fmt = str(body.get("format", "csv"))
    try:
        cap4, cap6 = int(body.get("cap_v4", 24)), int(body.get("cap_v6", 48))
    except (TypeError, ValueError):
        raise ApiError("Los topes de longitud deben ser números enteros.")
    if not (8 <= cap4 <= 32 and 16 <= cap6 <= 128):
        raise ApiError("Los topes deben estar entre 8 y 32 (IPv4) y entre 16 y 128 (IPv6).")
    if not os.path.isfile(vrps):
        raise ApiError(f"No existe el archivo de VRPs: {vrps}")
    if not os.path.isfile(ann):
        raise ApiError(f"No existe el archivo de anuncios: {ann}")
    if fmt not in ("csv", "bgpdump"):
        raise ApiError("El formato de anuncios debe ser csv o bgpdump.")
    h.state.start_run(vrps, ann, fmt, {4: cap4, 6: cap6}, bool(body.get("save", True)))
    h.send_json({"ok": True}, 202)


def api_open(h, q):
    path = service.normalize_path(str(h.read_json().get("path", "")))
    if not os.path.isfile(path):
        raise ApiError(f"No existe el archivo: {path}")
    h.state.start_open(path)
    h.send_json({"ok": True}, 202)


def api_ls(h, q):
    path = service.normalize_path(_q1(q, "path")) or os.getcwd()
    if os.path.isfile(path):
        path = os.path.dirname(path)
    if not os.path.isdir(path):
        raise ApiError(f"La carpeta no existe: {path}", 404)
    entries, scanned = [], 0
    try:
        with os.scandir(path) as it:
            for e in it:
                scanned += 1
                if scanned > LS_SCAN_LIMIT:
                    break
                try:
                    is_dir = e.is_dir()
                    size = None if is_dir else e.stat().st_size
                except OSError:
                    continue
                entries.append({"name": e.name, "dir": is_dir, "size": size})
    except PermissionError:
        raise ApiError("No hay permiso para leer esa carpeta.", 403)
    entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    parent = os.path.dirname(path)
    return h.send_json({"path": path, "parent": parent if parent != path else None,
                        "entries": entries[:LS_SHOW_LIMIT],
                        "truncated": scanned > LS_SCAN_LIMIT or len(entries) > LS_SHOW_LIMIT})


def api_sample(h, q):
    v = os.path.join(PROJECT_DIR, "data", "sample_vrps.json")
    a = os.path.join(PROJECT_DIR, "data", "sample_announcements.csv")
    h.send_json({"vrps": v, "announcements": a} if os.path.isfile(v) and os.path.isfile(a) else {})


def api_summary(h, q):
    h.send_json(service.summarize(h.state.require_results(), h.state.meta))


def api_alerts(h, q):
    alerts = h.state.require_results()
    items = service.filter_alerts(alerts, **parse_filters(q))
    items = service.sort_alerts(items, _q1(q, "orden", "severidad"), _q1(q, "dir") != "asc")
    page = paginate(items, q)
    page["items"] = [slim(a) for a in page["items"]]
    h.send_json(page)


def api_alert(h, q):
    h.state.require_results()
    a = h.state.by_id.get(_q1(q, "id"))
    if a is None:
        raise ApiError("No se encontró esa alerta.", 404)
    h.send_json(a)


def api_by_as(h, q):
    h.state.require_results()
    rows = h.state.as_rows
    text = _q1(q, "q").strip().lower()
    if text:
        rows = [r for r in rows if text in f"as{r['asn']}"]
    rows = service.sort_as_rows(rows, _q1(q, "orden", "alertas"), _q1(q, "dir") != "asc")
    h.send_json(paginate(rows, q, 25))


DOWNLOADS = {"csv": ("text/csv; charset=utf-8", "alertas.csv"),
             "roas": ("text/csv; charset=utf-8", "roas_sugeridas.csv"),
             "jsonl": ("application/x-ndjson; charset=utf-8", "alertas.jsonl")}


def api_download(h, q):
    alerts = h.state.require_results()
    kind = _q1(q, "tipo", "csv")
    if kind not in DOWNLOADS:
        raise ApiError("Tipo de descarga desconocido.")
    if kind == "jsonl":
        lines: Iterable[str] = service.jsonl_lines(alerts, h.state.meta)
    else:
        items = service.sort_alerts(service.filter_alerts(alerts, **parse_filters(q)),
                                    _q1(q, "orden", "severidad"), _q1(q, "dir") != "asc")
        lines = service.alerts_csv_lines(items) if kind == "csv" else service.roas_csv_lines(items)
    ctype, name = DOWNLOADS[kind]
    h.send_response(200)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Disposition", f'attachment; filename="{name}"')
    h.send_common_headers()
    h.end_headers()
    buf: List[str] = []
    for line in lines:
        buf.append(line)
        if len(buf) >= 2000:
            h.wfile.write("".join(buf).encode("utf-8"))
            buf.clear()
    if buf:
        h.wfile.write("".join(buf).encode("utf-8"))


ROUTES: Dict[tuple, Callable] = {
    ("GET", "/api/status"): api_status, ("POST", "/api/run"): api_run, ("POST", "/api/open"): api_open,
    ("GET", "/api/ls"): api_ls, ("GET", "/api/sample"): api_sample, ("GET", "/api/summary"): api_summary,
    ("GET", "/api/alerts"): api_alerts, ("GET", "/api/alert"): api_alert, ("GET", "/api/by_as"): api_by_as,
    ("GET", "/api/download"): api_download,
}


# ------------------------------------------------------------------ servidor HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = f"rpkiagent-gui/{__version__}"

    def log_message(self, *args) -> None:  # silencio: la consola queda limpia
        pass

    @property
    def state(self) -> AppState:
        return self.server.state  # type: ignore[attr-defined]

    def send_common_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")

    def send_json(self, obj, status: int = 200) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_common_headers()
        self.end_headers()
        self.wfile.write(data)

    def read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ApiError("Content-Length inválido.")
        if length > MAX_BODY:
            raise ApiError("La solicitud es demasiado grande.", 413)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise ApiError("El cuerpo de la solicitud no es JSON válido.")
        if not isinstance(body, dict):
            raise ApiError("El cuerpo de la solicitud debe ser un objeto JSON.")
        return body

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        try:
            if self.headers.get("Host", "") not in self.server.allowed_hosts:  # type: ignore[attr-defined]
                return self.send_json({"error": "Host no permitido."}, 403)
            url = urlparse(self.path)
            q = parse_qs(url.query)
            if method == "GET" and url.path == "/":
                return self._index()
            if method == "GET" and url.path == "/favicon.ico":
                self.send_response(204)
                self.send_common_headers()
                self.end_headers()
                return
            if not url.path.startswith("/api/"):
                return self.send_json({"error": "No encontrado."}, 404)
            token = self.headers.get("X-Token") or _q1(q, "t")
            if not secrets.compare_digest(token.encode(), self.server.token.encode()):  # type: ignore[attr-defined]
                return self.send_json({"error": "Token inválido. Recarga la página."}, 403)
            route = ROUTES.get((method, url.path))
            if route is None:
                return self.send_json({"error": "No encontrado."}, 404)
            route(self, q)
        except ApiError as exc:
            self.send_json({"error": str(exc)}, exc.status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # pragma: no cover
            traceback.print_exc()
            try:
                self.send_json({"error": "Error interno del servidor."}, 500)
            except OSError:
                pass

    def _index(self) -> None:
        with open(os.path.join(WEB_DIR, "index.html"), encoding="utf-8") as fh:
            html = fh.read().replace("__TOKEN__", self.server.token).replace("__VERSION__", __version__)  # type: ignore[attr-defined]
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_common_headers()
        self.end_headers()
        self.wfile.write(data)


def make_server(port: int = 8765, state: Optional[AppState] = None) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    srv.state = state or AppState()  # type: ignore[attr-defined]
    srv.token = secrets.token_urlsafe(24)  # type: ignore[attr-defined]
    p = srv.server_address[1]
    srv.allowed_hosts = {f"127.0.0.1:{p}", f"localhost:{p}"}  # type: ignore[attr-defined]
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="rpkiagent.gui", description="Interfaz gráfica local de rpkiagent.")
    ap.add_argument("--port", type=int, default=8765, help="Puerto local (por defecto 8765)")
    ap.add_argument("--no-browser", action="store_true", help="No abrir el navegador automáticamente")
    args = ap.parse_args(argv)
    srv = None
    for port in range(args.port, args.port + 10):
        try:
            srv = make_server(port)
            break
        except OSError:
            continue
    if srv is None:
        print(f"No se pudo abrir ningún puerto entre {args.port} y {args.port + 9}.", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"rpkiagent {__version__}: interfaz gráfica en {url}")
    print("Ábrela en tu navegador. Solo escucha en este computador. Detén el servidor con Ctrl+C.")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
