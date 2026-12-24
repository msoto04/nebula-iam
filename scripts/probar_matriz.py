#!/usr/bin/env python3
"""R-08: verifica la matriz de acceso con pruebas reales en Grafana.

  python scripts/probar_matriz.py

Elige del realm una persona activa de cada perfil (Sistemas, Desarrollo, Auditoria y un
tercero), la hace entrar en Grafana a traves de Keycloak, como un navegador, e intenta
las tres operaciones del enunciado:
  Lectura         abrir un panel (dashboard) existente
  Escritura       crear un panel nuevo
  Administracion  crear un equipo de usuarios (gestion de usuarios de la organizacion)
y compara el resultado con la matriz: Sistemas administra, Desarrollo escribe,
Auditoria y terceros solo leen.

Cada persona probada recibe una contrasena aleatoria que no se guarda; al terminar se
cierran sus sesiones de Grafana y se borra lo que se haya podido crear.
Resultado en evidencias/matriz_<fecha y hora>/resultado.md.
"""
import datetime as dt
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
sys.path.insert(0, RAIZ)
sys.path.insert(0, AQUI)
import configurar as cf  # noqa: E402
from medir_ventana import GF, Error, adm, entrar_grafana, gf  # noqa: E402

PERFILES = [  # (perfil, como encontrarlo, que deberia poder hacer: lectura, escritura, administracion)
    ("Sistemas", lambda a: a.get("tipo_identidad") == "persona" and a.get("departamento") == "Sistemas", (1, 1, 1)),
    ("Desarrollo", lambda a: a.get("tipo_identidad") == "persona" and a.get("departamento") == "Desarrollo", (1, 1, 0)),
    ("Auditoría", lambda a: a.get("tipo_identidad") == "persona" and a.get("departamento") == "Auditoría", (1, 0, 0)),
    ("Tercero", lambda a: a.get("tipo_identidad") == "tercero", (1, 0, 0)),
]
PANEL_UID = "nebula-matriz"


def ahora():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def gf_admin(metodo, ruta, datos=None):
    """Grafana con la cuenta de administrador local (preparacion y limpieza)."""
    from medir_ventana import GF_AUTH
    cab = dict(GF_AUTH, **({"Content-Type": "application/json"} if datos is not None else {}))
    req = urllib.request.Request(GF + ruta, method=metodo, headers=cab,
                                 data=json.dumps(datos).encode() if datos is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            t = r.read().decode()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def intento(op, metodo, ruta, datos=None):
    """Hace la peticion con la sesion de la persona. Devuelve (codigo HTTP, cuerpo)."""
    cab = {"Origin": GF}
    if datos is not None:
        cab["Content-Type"] = "application/json"
    req = urllib.request.Request(GF + ruta, method=metodo, headers=cab,
                                 data=json.dumps(datos).encode() if datos is not None else None)
    try:
        r = op.open(req, timeout=10)
        t = r.read().decode(errors="replace")
        return r.status, (json.loads(t) if t[:1] in "{[" else {})
    except urllib.error.HTTPError as e:
        return e.code, {}


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    marca = dt.datetime.now(dt.timezone.utc)
    carpeta = os.path.join(RAIZ, "evidencias", "matriz_" + marca.strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(carpeta)

    # Panel de referencia para la prueba de lectura (lo crea el administrador local de Grafana)
    if gf_admin("GET", f"/api/dashboards/uid/{PANEL_UID}") is None:
        gf_admin("POST", "/api/dashboards/db", {"dashboard": {"uid": PANEL_UID, "title": "Nébula: panel de prueba",
                                                              "panels": []}, "overwrite": True})

    usuarios = adm("GET", "/users?briefRepresentation=false&max=1000")
    filas, todo_ok = [], True
    for perfil, criterio, esperado in PERFILES:
        elegido = None
        for u in sorted(usuarios, key=lambda x: x["username"]):
            a = {k: (v or [""])[0] for k, v in u.get("attributes", {}).items()}
            if u["enabled"] and a.get("situacion") == "activa" and criterio(a):
                elegido = u
                break
        if not elegido:
            filas.append((perfil, "-", "-", "no hay ninguna persona activa con este perfil", "", "", "", ""))
            print(f"{perfil}: no hay ninguna persona activa con este perfil")
            continue
        nombre = f"{elegido.get('firstName', '')} {elegido.get('lastName', '')}".strip()
        ident = elegido["username"].upper()
        print(f"\n{perfil}: {ident} {nombre}", flush=True)
        clave = secrets.token_urlsafe(18) + "-Nb7"
        adm("PUT", f"/users/{elegido['id']}/reset-password", {"type": "password", "value": clave, "temporary": False})
        try:
            op = entrar_grafana(elegido["username"], clave)
        except (Error, urllib.error.URLError) as e:
            todo_ok = False
            filas.append((perfil, ident, nombre, f"no pudo iniciar sesión: {e}", "", "", "", ahora()))
            print(f"  no pudo iniciar sesión: {e}")
            continue
        rol = intento(op, "GET", "/api/user/orgs")[1][0]["role"]
        sufijo = secrets.token_hex(3)
        pruebas = [
            ("Lectura", "GET", f"/api/dashboards/uid/{PANEL_UID}", None),
            ("Escritura", "POST", "/api/dashboards/db",
             {"dashboard": {"title": f"Prueba matriz {perfil} {sufijo}", "panels": []}, "overwrite": False}),
            ("Administración", "POST", "/api/teams", {"name": f"prueba-matriz-{sufijo}"}),
        ]
        celdas = []
        for (nombre_op, metodo, ruta, datos), debe in zip(pruebas, esperado):
            hora = ahora()
            codigo, cuerpo = intento(op, metodo, ruta, datos)
            puede = 200 <= codigo < 300
            ok = puede == bool(debe)
            todo_ok &= ok
            celdas.append(f"{'SÍ' if puede else 'no'} ({codigo}) {'✓' if ok else '✗ NO COINCIDE'}")
            print(f"  {hora[11:23]}  {nombre_op:<15} {'permitido' if puede else 'denegado '} (HTTP {codigo})  "
                  f"esperado: {'permitido' if debe else 'denegado'}  {'OK' if ok else 'NO COINCIDE'}", flush=True)
            # Limpieza de lo creado
            if puede and nombre_op == "Escritura" and cuerpo.get("uid"):
                gf_admin("DELETE", f"/api/dashboards/uid/{cuerpo['uid']}")
            if puede and nombre_op == "Administración" and cuerpo.get("teamId"):
                gf_admin("DELETE", f"/api/teams/{cuerpo['teamId']}")
        filas.append((perfil, ident, nombre, rol, *celdas, ahora()))
        g = gf("GET", "/api/users/lookup?" + urllib.parse.urlencode({"loginOrEmail": elegido.get("email", "")}))
        if g:
            gf("POST", f"/api/admin/users/{g['id']}/logout")

    lineas = ["# Matriz de acceso verificada en Grafana", "",
              f"- Prueba: {marca.isoformat(timespec='seconds')} (UTC), contra {GF}",
              "- Cada persona inicia sesión de verdad a través de Keycloak (OIDC con PKCE) e intenta las tres "
              "operaciones con su propia sesión.",
              "- Lectura: abrir un panel existente. Escritura: crear un panel. Administración: crear un equipo de "
              "usuarios. Entre paréntesis, el código HTTP que devolvió Grafana.",
              f"- Resultado: **{'la matriz se cumple en todos los perfiles' if todo_ok else 'HAY DIFERENCIAS con la matriz'}**",
              "", "| Perfil | Persona | Nombre | Rol en Grafana | Lectura | Escritura | Administración | Hora (UTC) |",
              "|---|---|---|---|---|---|---|---|"]
    for f in filas:
        lineas.append("| " + " | ".join(str(x).replace("|", "/") if x else "-" for x in f[:7])
                      + f" | {f[7][11:23] if f[7] else '-'} |")
    lineas += ["", "Matriz esperada: Sistemas administra, Desarrollo escribe, Auditoría y terceros solo leen. "
               "Lo creado durante la prueba se borra al terminar y se cierran las sesiones de las personas probadas.", ""]
    with open(os.path.join(carpeta, "resultado.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lineas))
    print(f"\n{'La matriz se cumple en todos los perfiles.' if todo_ok else 'HAY DIFERENCIAS con la matriz.'}")
    print(f"Resultado en: {carpeta}")
    sys.exit(0 if todo_ok else 1)


if __name__ == "__main__":
    main()
