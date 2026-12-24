#!/usr/bin/env python3
"""Responde a las preguntas del reto sobre una persona, con hechos y marca de tiempo.

  python scripts/comprobar.py N-1003            # por id, usuario, correo o nombre
  python scripts/comprobar.py "Sara Prats"
  python scripts/comprobar.py --todos           # tabla de todas las identidades
  python scripts/comprobar.py --todos --guardar # ademas la guarda en evidencias/

Consulta dos fuentes y las compara:
  - Keycloak: si la cuenta puede iniciar sesion y que rol llevaria su proximo token.
  - Grafana:  que rol tiene ahora y cuantas sesiones siguen abiertas.
Si no coinciden (por ejemplo, alguien trasladado que aun no ha vuelto a entrar), lo avisa.
Solo lee: no cambia nada en ningun sistema.

Variables (con sus valores por defecto): KC_URL, KC_REALM, KC_ADMIN_USER, KC_ADMIN_PASSWORD,
GRAFANA_URL=http://localhost:3000 (vacia: no consulta Grafana), GRAFANA_ADMIN_USER=admin, GRAFANA_ADMIN_PASSWORD.
"""
import argparse
import base64
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KC = os.environ.get("KC_URL", "http://localhost:8080").rstrip("/")
REALM = os.environ.get("KC_REALM", "nebula")
GF = os.environ.get("GRAFANA_URL", "http://localhost:3000").rstrip("/")
GF_AUTH = "Basic " + base64.b64encode(
    (os.environ.get("GRAFANA_ADMIN_USER", "admin") + ":" +
     os.environ.get("GRAFANA_ADMIN_PASSWORD", "nebula-grafana-2026")).encode()).decode()

# Mismo criterio que GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH del docker-compose.yml
def rol_grafana(roles):
    if "grafana-admin" in roles:
        return "Admin"
    if "grafana-editor" in roles:
        return "Editor"
    return "Viewer"

NIVELES = {"Viewer": (True, False, False), "Editor": (True, True, False), "Admin": (True, True, True)}


def http(metodo, url, datos=None, cabeceras=None, form=False):
    cuerpo = None
    cab = dict(cabeceras or {})
    if datos is not None:
        cuerpo = (urllib.parse.urlencode(datos) if form else json.dumps(datos)).encode()
        cab["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, cuerpo, cab, method=metodo), timeout=15) as r:
            t = r.read().decode()
            return r.status, json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except OSError as e:
        return 0, str(e)


class Keycloak:
    def __init__(self):
        e, r = http("POST", f"{KC}/realms/master/protocol/openid-connect/token", {
            "grant_type": "password", "client_id": "admin-cli",
            "username": os.environ.get("KC_ADMIN_USER", "admin"),
            "password": os.environ.get("KC_ADMIN_PASSWORD", "nebula-admin-2026")}, form=True)
        if e != 200:
            sys.exit(f"ERROR: no puedo entrar en Keycloak ({e}): {r}")
        self.cab = {"Authorization": "Bearer " + r["access_token"]}
        self.grafana = self.get("/clients?clientId=grafana")[0]["id"]

    def get(self, ruta):
        e, r = http("GET", f"{KC}/admin/realms/{REALM}{ruta}", cabeceras=self.cab)
        if e != 200:
            sys.exit(f"ERROR {e} en Keycloak {ruta}: {r}")
        return r

    def usuarios(self):
        todos, inicio = [], 0
        while True:
            lote = self.get(f"/users?briefRepresentation=false&first={inicio}&max=200")
            todos += lote
            if len(lote) < 200:
                return todos
            inicio += 200

    def detalle(self, u):
        at = {k: (v or [""])[0] for k, v in u.get("attributes", {}).items()}
        bloqueo = self.get(f"/attack-detection/brute-force/users/{u['id']}")
        token = self.get(f"/clients/{self.grafana}/evaluate-scopes/generate-example-access-token"
                         f"?scope=openid&userId={u['id']}")
        roles = [r for r in token.get("roles", []) if r.startswith("grafana-")]
        grupos = [g["name"] for g in self.get(f"/users/{u['id']}/groups")]
        sesiones = self.get(f"/users/{u['id']}/sessions")
        hoy = dt.date.today().isoformat()
        motivos = []
        if not u["enabled"]:
            motivos.append(f"cuenta deshabilitada ({at.get('situacion') or 'sin situacion'})")
        if bloqueo.get("disabled"):
            motivos.append(f"bloqueada por fuerza bruta ({bloqueo.get('numFailures')} fallos)")
        avisos = []
        if at.get("caducidad") and at["caducidad"] < hoy and u["enabled"]:
            avisos.append(f"caducó el {at['caducidad']} pero sigue habilitada: ejecuta aprovisionar.py")
        return {"id": at.get("id_nebula") or "(fuera del CSV)", "usuario": u["username"],
                "nombre": " ".join(x for x in (u.get("firstName"), u.get("lastName")) if x and x != "-"),
                "email": u.get("email", ""), "tipo": at.get("tipo_identidad", "?"),
                "situacion": at.get("situacion", "?"), "grupos": grupos,
                "responsable": at.get("patrocinador") or at.get("propietario") or "",
                "caducidad": at.get("caducidad", ""), "ultimo_evento": at.get("ultimo_evento", ""),
                "entra": not motivos, "motivos": motivos, "avisos": avisos,
                "rol_token": rol_grafana(roles) if not motivos else None,
                "sesiones_kc": len(sesiones)}


def grafana(email):
    """Estado actual en Grafana, o None si nunca ha entrado; texto si Grafana no responde."""
    if not GF:
        return "no consultado"
    cab = {"Authorization": GF_AUTH}
    e, u = http("GET", f"{GF}/api/users/lookup?" + urllib.parse.urlencode({"loginOrEmail": email}),
                cabeceras=cab)
    if e == 404:
        return None
    if e != 200:
        return f"Grafana no responde ({e})"
    _, orgs = http("GET", f"{GF}/api/users/{u['id']}/orgs", cabeceras=cab)
    _, tokens = http("GET", f"{GF}/api/admin/users/{u['id']}/auth-tokens", cabeceras=cab)
    return {"rol": next((o["role"] for o in orgs if o.get("orgId") == 1), orgs[0]["role"] if orgs else "-"),
            "desactivado": u.get("isDisabled", False),
            "sesiones": len(tokens) if isinstance(tokens, list) else 0,
            "ultima": max((t.get("seenAt") or "" for t in tokens), default="") if isinstance(tokens, list) else ""}


def si(x):
    return "SÍ" if x else "no"


def ficha(d, g):
    lin = [f"{d['id']}  {d['nombre']}  ({d['tipo']}, {d['situacion']})  usuario {d['usuario']}"]
    lin.append(f"  Grupos en Keycloak: {', '.join(d['grupos']) or 'ninguno'}"
               + (f" | responsable: {d['responsable']}" if d["responsable"] else "")
               + (f" | caduca: {d['caducidad']}" if d["caducidad"] else ""))
    lin.append(f"  Último evento aplicado: {d['ultimo_evento'] or '-'}")
    if d["entra"]:
        l, w, a = NIVELES[d["rol_token"]]
        lin.append(f"  ¿Puede iniciar sesión? SÍ  -> entraría como {d['rol_token']} en Grafana")
        lin.append(f"  ¿Lectura? {si(l)}   ¿Escritura? {si(w)}   ¿Administración? {si(a)}")
    else:
        lin.append(f"  ¿Puede iniciar sesión? NO  ({'; '.join(d['motivos'])})")
        lin.append("  ¿Lectura? no   ¿Escritura? no   ¿Administración? no  (con un inicio de sesión nuevo)")
    lin.append(f"  Sesiones abiertas en Keycloak: {d['sesiones_kc']}")
    if isinstance(g, str):
        lin.append(f"  Grafana: {g}")
    elif g is None:
        lin.append("  Grafana: nunca ha iniciado sesión, no hay nada que revocar")
    else:
        lin.append(f"  Grafana ahora: rol {g['rol']}, sesiones abiertas {g['sesiones']}"
                   + (f", última actividad {g['ultima']}" if g["ultima"] else "")
                   + (", usuario desactivado" if g["desactivado"] else ""))
        esperado = d["rol_token"] if d["entra"] else None
        if g["sesiones"] and not d["entra"]:
            d["avisos"].append(f"no puede entrar, pero conserva {g['sesiones']} sesión(es) abierta(s) en Grafana")
        elif esperado and g["rol"] != esperado:
            d["avisos"].append(f"Grafana aún le da rol {g['rol']}; con su próximo inicio de sesión será {esperado}"
                               + (f". Tiene {g['sesiones']} sesión(es) abierta(s) con el rol antiguo"
                                  if g["sesiones"] else ""))
    for a in d["avisos"]:
        lin.append(f"  ATENCIÓN: {a}")
    return "\n".join(lin)


def buscar(usuarios, texto):
    t = texto.strip().lower()
    for campo in ("id_nebula", "username", "email"):
        hall = [u for u in usuarios if t == (((u.get("attributes", {}).get(campo) or [""])[0]
                                              if campo == "id_nebula" else u.get(campo, "")) or "").lower()]
        if hall:
            return hall
    return [u for u in usuarios if t in f"{u.get('firstName', '')} {u.get('lastName', '')}".lower()]


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="¿Puede esta persona acceder? ¿Con qué nivel?")
    p.add_argument("quien", nargs="?", help="id de Nébula, usuario, correo o parte del nombre")
    p.add_argument("--todos", action="store_true")
    p.add_argument("--guardar", action="store_true", help="guarda la salida en evidencias/")
    a = p.parse_args()
    if not a.quien and not a.todos:
        p.error("indica a quién comprobar o usa --todos")

    marca = dt.datetime.now(dt.timezone.utc)
    kc = Keycloak()
    usuarios = kc.usuarios()
    salida = [f"Comprobación: {marca.isoformat(timespec='seconds')} (UTC) | Keycloak {KC} | Grafana {GF}", ""]

    if a.todos:
        filas = []
        for u in sorted(usuarios, key=lambda u: u["username"]):
            d = kc.detalle(u)
            g = grafana(d["email"]) if d["email"] else None
            ficha(d, g)   # calcula los avisos
            gr = g if isinstance(g, dict) else {}
            filas.append((d["id"], d["nombre"][:22], d["tipo"], d["situacion"],
                          "SÍ" if d["entra"] else "no", d["rol_token"] or "-",
                          gr.get("rol", "-"), str(gr.get("sesiones", "-")),
                          d["responsable"][:16] or "-", "; ".join(d["avisos"])))
        cab = ("ID", "Nombre", "Tipo", "Situación", "Entra", "Rol nuevo", "Rol Grafana", "Ses.", "Responsable", "Avisos")
        anchos = [max(len(str(f[i])) for f in filas + [cab]) for i in range(len(cab) - 1)]
        for f in [cab] + filas:
            salida.append("  ".join(str(x).ljust(w) for x, w in zip(f, anchos)) + "  " + f[-1])
        # Duplicados: misma persona con dos cuentas
        vistos = {}
        for u in usuarios:
            for clave in ((u.get("attributes", {}).get("id_nebula") or [""])[0], (u.get("email") or "").lower()):
                if clave:
                    vistos.setdefault(clave, set()).add(u["username"])
        dup = {k: v for k, v in vistos.items() if len(v) > 1}
        salida += ["", f"Identidades: {len(usuarios)}. Duplicadas: "
                   + (", ".join(f"{k} -> {sorted(v)}" for k, v in dup.items()) if dup else "ninguna")]
        sin = [f[0] for f in filas if f[8] == "-"]
        salida.append("Sin propietario ni patrocinador: " + (", ".join(sin) if sin else "ninguna"))
    else:
        hallados = buscar(usuarios, a.quien)
        if not hallados:
            salida.append(f"'{a.quien}' no existe en Keycloak: no puede iniciar sesión.")
        for u in hallados:
            d = kc.detalle(u)
            salida += [ficha(d, grafana(d["email"]) if d["email"] else None), ""]

    texto = "\n".join(salida)
    print(texto)
    if a.guardar:
        os.makedirs(os.path.join(RAIZ, "evidencias"), exist_ok=True)
        ruta = os.path.join(RAIZ, "evidencias", f"comprobacion_{marca.strftime('%Y%m%dT%H%M%SZ')}.txt")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(texto + "\n")
        print(f"\nGuardado en {ruta}")


if __name__ == "__main__":
    main()
