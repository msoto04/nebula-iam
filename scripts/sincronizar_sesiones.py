#!/usr/bin/env python3
"""R-07: cierre de sesion de Keycloak hacia Grafana.

Grafana no implementa el cierre de sesion OIDC por back-channel: si una persona cierra
su sesion en Keycloak (o se la cierra un administrador, o caduca), Grafana no se entera
y su sesion sigue abierta. Este vigilante lo compensa: cada pocos segundos revisa quien
tiene sesiones abiertas en Grafana y, si esa persona ya no tiene ninguna sesion en
Keycloak o su cuenta esta desactivada, le cierra tambien las de Grafana.

Lo arranca docker-compose.yml como servicio "sincronizador". Tambien puede ejecutarse a mano:
  python scripts/sincronizar_sesiones.py              # vigila sin parar
  python scripts/sincronizar_sesiones.py --una-vez    # una sola pasada

Cada cierre queda en registros/sesiones.jsonl con su hora (UTC) y el motivo.
Solo actua sobre usuarios de Grafana que entraron por Keycloak; el administrador
local de Grafana no se toca. Si no encuentra a la persona en Keycloak, no hace nada.
"""
import argparse
import base64
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KC = os.environ.get("KC_URL", "http://localhost:8080").rstrip("/")
REALM = os.environ.get("KC_REALM", "nebula")
GF = os.environ.get("GRAFANA_URL", "http://localhost:3000").rstrip("/")
INTERVALO = float(os.environ.get("SINC_INTERVALO", "3"))
REGISTRO = os.environ.get("NEBULA_REGISTRO_SESIONES") or os.path.join(RAIZ, "registros", "sesiones.jsonl")
GF_AUTH = "Basic " + base64.b64encode(
    (os.environ.get("GRAFANA_ADMIN_USER", "admin") + ":" +
     os.environ.get("GRAFANA_ADMIN_PASSWORD", "nebula-grafana-2026")).encode()).decode()


def ahora():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def http(metodo, url, cab, datos=None, form=False):
    cuerpo = None
    if datos is not None:
        cuerpo = urllib.parse.urlencode(datos).encode() if form else json.dumps(datos).encode()
        cab = dict(cab, **{"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"})
    elif metodo == "POST":
        cuerpo = b""
    req = urllib.request.Request(url, cuerpo, cab, method=metodo)
    servicio = "Keycloak" if url.startswith(KC) else "Grafana"
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            t = r.read().decode()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        raise OSError(f"{servicio} respondio {e.code} en {url.split('?')[0]}")
    except urllib.error.URLError as e:
        raise OSError(f"{servicio} no responde en {url.split('/', 3)[2]} ({e.reason})")


class Vigilante:
    def __init__(self):
        self.token, self.caduca, self.avisados = None, 0, set()
        os.makedirs(os.path.dirname(REGISTRO), exist_ok=True)

    def kc(self, ruta):
        if time.time() > self.caduca:
            r = http("POST", f"{KC}/realms/master/protocol/openid-connect/token", {}, {
                "grant_type": "password", "client_id": "admin-cli",
                "username": os.environ.get("KC_ADMIN_USER", "admin"),
                "password": os.environ.get("KC_ADMIN_PASSWORD", "nebula-admin-2026")}, form=True)
            self.token, self.caduca = r["access_token"], time.time() + 30
        return http("GET", f"{KC}/admin/realms/{REALM}{ruta}", {"Authorization": "Bearer " + self.token})

    def gf(self, metodo, ruta):
        return http(metodo, GF + ruta, {"Authorization": GF_AUTH})

    def persona_keycloak(self, u):
        for campo, valor in (("email", u.get("email")), ("username", u.get("login"))):
            if valor:
                r = self.kc("/users?" + urllib.parse.urlencode({campo: valor, "exact": "true"}))
                if r:
                    return r[0]
        return None

    def pasada(self):
        cerradas = 0
        usuarios = self.gf("GET", "/api/users/search?perpage=1000&page=1").get("users", [])
        for u in usuarios:
            if not u.get("authLabels"):
                continue   # usuario local de Grafana (p. ej. admin): no depende de Keycloak
            tokens = self.gf("GET", f"/api/admin/users/{u['id']}/auth-tokens") or []
            if not tokens:
                continue
            p = self.persona_keycloak(u)
            if p is None:
                if u["id"] not in self.avisados:
                    self.avisados.add(u["id"])
                    print(f"{ahora()}  aviso: {u.get('login')} no aparece en Keycloak; no se toca", flush=True)
                continue
            if not p.get("enabled", True):
                motivo = "cuenta desactivada en Keycloak"
            elif not self.kc(f"/users/{p['id']}/sessions"):
                motivo = "sin sesion en Keycloak"
            else:
                continue
            self.gf("POST", f"/api/admin/users/{u['id']}/logout")
            cerradas += 1
            linea = {"hora": ahora(), "resultado": "sesiones_grafana_cerradas", "usuario": p["username"],
                     "email": u.get("email"), "sesiones": len(tokens), "motivo": motivo}
            with open(REGISTRO, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(linea, ensure_ascii=False) + "\n")
            print(f"{linea['hora']}  {p['username']}: {len(tokens)} sesion(es) de Grafana cerrada(s) ({motivo})",
                  flush=True)
        return cerradas


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    a = argparse.ArgumentParser(description="Cierra en Grafana las sesiones que ya no existen en Keycloak (R-07)")
    a.add_argument("--una-vez", action="store_true")
    args = a.parse_args()
    v = Vigilante()
    print(f"{ahora()}  vigilando sesiones cada {INTERVALO:g} s (Keycloak {KC}, Grafana {GF})", flush=True)
    ultimo_error = ""
    while True:
        try:
            v.pasada()
        except (OSError, ValueError, KeyError) as e:
            if str(e) != ultimo_error:   # no repetir el mismo aviso cada 3 segundos
                print(f"{ahora()}  {e}; se reintenta cada {INTERVALO:g} s", flush=True)
                ultimo_error = str(e)
        else:
            if ultimo_error:
                print(f"{ahora()}  conexion recuperada con Keycloak y Grafana", flush=True)
            ultimo_error = ""
        if args.una_vez:
            return
        time.sleep(INTERVALO)


if __name__ == "__main__":
    main()
