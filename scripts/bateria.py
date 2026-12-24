#!/usr/bin/env python3
"""Bateria de evidencias: demuestra los criterios de aceptacion del aprovisionamiento
y deja un informe con marcas de tiempo.

  python scripts/bateria.py                    # con el CSV de desarrollo
  python scripts/bateria.py --csv reto.csv     # con cualquier CSV del mismo formato

Trabaja en un realm aparte, "nebula-pruebas", que BORRA y vuelve a crear en cada
ejecucion. El realm "nebula" de la demostracion no se toca.

Comprueba, en este orden:
  CA-07  corte provocado a mitad de un evento, recuperacion al reejecutar
  R-11   idempotencia: una tercera ejecucion no cambia nada
  CA-01  todas las altas validas existen con propietario o patrocinador
  CA-09  los eventos anomalos se rechazan con error registrado y sin duplicados
  CA-02  tras un traslado, solo quedan los permisos del departamento de destino
  CA-04  tras una reincorporacion, accede sin los permisos de su etapa anterior
  CA-06  cuentas tecnicas documentadas y sin inicio de sesion
  R-03   prorroga: la rechaza quien no es patrocinador y la acepta el patrocinador
  CA-05  al vencer la caducidad, el tercero no puede iniciar sesion
  R-02   inventario sin identidades sin responsable

Resultado en evidencias/bateria_<fecha y hora>/: informe.md con la tabla de resultados
y, al lado, la salida completa de cada comando y el registro de auditoria.
Las contrasenas de prueba se generan al azar y no se guardan en ningun sitio.
"""
import datetime as dt
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REALM = "nebula-pruebas"
os.environ["KC_REALM"] = REALM
AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
sys.path.insert(0, RAIZ)
sys.path.insert(0, AQUI)
import configurar as cf  # noqa: E402
import aprovisionar as ap  # noqa: E402

cf.REALM = REALM
ROLES = {"Sistemas": ["grafana-admin"], "Desarrollo": ["grafana-editor"]}   # matriz de acceso
_token = [0.0]


def ahora():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def adm(metodo, ruta, datos=None, admite404=False):
    """API de administracion del realm de pruebas (renueva el token de admin a tiempo)."""
    if time.time() - _token[0] > 30:
        cf.entrar()
        _token[0] = time.time()
    return cf.pedir(metodo, f"/admin/realms/{REALM}{ruta}", datos, admite404=admite404)


def usuario(ident):
    r = adm("GET", "/users?" + urllib.parse.urlencode(
        {"username": ident.lower(), "exact": "true", "briefRepresentation": "false"}))
    return r[0] if r else None


def atributo(u, nombre):
    return (u.get("attributes", {}).get(nombre) or [""])[0]


def roles_token(u):
    gid = adm("GET", "/clients?clientId=grafana")[0]["id"]
    t = adm("GET", f"/clients/{gid}/evaluate-scopes/generate-example-access-token?scope=openid&userId={u['id']}")
    return sorted(r for r in t.get("roles", []) if r.startswith("grafana-"))


def grupos(u):
    return sorted(g["name"] for g in adm("GET", f"/users/{u['id']}/groups"))


def intentar_login(u):
    """Inicio de sesion real con usuario y contrasena. Devuelve 'ENTRA' o el error de Keycloak."""
    clave = secrets.token_urlsafe(18) + "-Nb7"
    adm("PUT", f"/users/{u['id']}/reset-password", {"type": "password", "value": clave, "temporary": False})
    datos = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                    "username": u["username"], "password": clave}).encode()
    try:
        urllib.request.urlopen(f"{cf.KC}/realms/{REALM}/protocol/openid-connect/token", datos, timeout=15)
        return "ENTRA"
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode()).get("error_description", f"HTTP {e.code}")
        except ValueError:
            return f"HTTP {e.code}"


class Bateria:
    def __init__(self, csv):
        self.csv = os.path.abspath(csv)
        self.marca = dt.datetime.now(dt.timezone.utc)
        self.dir = os.path.join(RAIZ, "evidencias", "bateria_" + self.marca.strftime("%Y%m%dT%H%M%SZ"))
        os.makedirs(self.dir)
        self.prorrogas = os.path.join(self.dir, "prorrogas.csv")
        self.registro = os.path.join(self.dir, "auditoria.jsonl")
        self.filas, self.n, self.entorno = [], 0, None

    def anotar(self, ca, que, ok, detalle, evidencia=""):
        hora = ahora()
        self.filas.append((ca, que, ok, detalle, evidencia, hora))
        print(f"  {'PASA ' if ok else 'FALLA'}  {ca:<6} {que}: {detalle}", flush=True)

    def ejecutar(self, nombre, script, *args):
        """Ejecuta un script del proyecto contra el realm de pruebas y guarda su salida."""
        self.n += 1
        fichero = f"{self.n:02d}_{nombre}.txt"
        orden = [sys.executable, os.path.join(AQUI, script)] + list(args)
        inicio = ahora()
        r = subprocess.run(orden, env=self.entorno, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        with open(os.path.join(self.dir, fichero), "w", encoding="utf-8") as fh:
            fh.write(f"Inicio: {inicio}\nFin:    {ahora()}\nOrden:  {script} {' '.join(args)}\n"
                     f"Codigo de salida: {r.returncode}\n\n{r.stdout}{r.stderr}")
        return r.returncode, r.stdout + r.stderr, fichero

    def preparar(self):
        print(f"Preparando el realm {REALM} desde cero...", flush=True)
        cf.entrar()
        if cf.pedir("GET", f"/admin/realms/{REALM}", admite404=True) is not None:
            cf.pedir("DELETE", f"/admin/realms/{REALM}")
        secreto, _ = cf.preparar_realm()
        _token[0] = time.time()
        self.entorno = dict(os.environ, KC_URL=cf.KC, KC_REALM=REALM, KC_SCIM_CLIENT_ID="conector-scim",
                            KC_SCIM_CLIENT_SECRET=secreto, NEBULA_REGISTRO=self.registro,
                            GRAFANA_URL="", PYTHONIOENCODING="utf-8")

    def plan(self):
        """Lo que deberia ocurrir segun las reglas, calculado sin tocar Keycloak."""
        rechazos = []
        eventos, _ = ap.leer_csv(self.csv, lambda ev, m: rechazos.append((ev, str(m))))
        corte = max([dt.date.today()] + [e["fecha"] for e in eventos])
        historias = ap.planificar(eventos, corte, None, lambda ev, m: rechazos.append((ev, str(m))))
        return eventos, historias, rechazos, corte

    def correr(self):
        eventos, historias, rechazos, corte = self.plan()
        comun = ["--csv", self.csv, "--prorrogas", self.prorrogas]
        print(f"\nCSV: {os.path.basename(self.csv)}. Identidades esperadas: {len(historias)}. "
              f"Anomalos esperados: {len(rechazos)}\n", flush=True)

        # CA-07 y R-11
        pasos = [(ev, e) for h in historias.values() for ev, e in h["pasos"] if ev["tipo_evento"] != "caducidad"]
        pasos.sort(key=lambda x: (x[0]["fecha"], x[0]["orden"]))
        corte_en = next((ev for ev, _ in pasos if ev["tipo_evento"] == "traslado"), pasos[len(pasos) // 2][0])
        rc1, _, f1 = self.ejecutar("corte_provocado", "aprovisionar.py", "--todo", "--fallar-en",
                                   corte_en["evento_id"], *comun)
        rc2, s2, f2 = self.ejecutar("recuperacion", "aprovisionar.py", "--todo", *comun)
        rc3, s3, f3 = self.ejecutar("repeticion", "aprovisionar.py", "--todo", *comun)
        conforme = f"Verificacion: {len(historias)} de {len(historias)}" in s2
        self.anotar("CA-07", "error a mitad de ejecucion",
                    rc1 == 3 and rc2 == 0 and conforme,
                    f"corte en {corte_en['evento_id']} ({corte_en['tipo_evento']} de {corte_en['id_nebula']}); "
                    f"la reejecucion deja {len(historias)} de {len(historias)} cuentas conformes" if conforme
                    else f"codigos {rc1}/{rc2}; la reejecucion no dejo todas las cuentas conformes",
                    f"{f1}, {f2}")
        self.anotar("R-11", "idempotencia", rc3 == 0 and "Aplicados: 0" in s3,
                    "una tercera ejecucion no aplica ningun cambio" if "Aplicados: 0" in s3
                    else "la tercera ejecucion volvio a aplicar cambios", f3)

        # CA-01
        faltan, sin_resp = [], []
        for ident, h in historias.items():
            u = usuario(ident)
            if not u:
                faltan.append(ident)
            elif not (atributo(u, "propietario") or atributo(u, "patrocinador")):
                sin_resp.append(ident)
        self.anotar("CA-01", "altas con propietario o patrocinador", not faltan and not sin_resp and rc2 == 0,
                    f"{len(historias)} identidades creadas, todas con responsable" if not faltan and not sin_resp
                    else f"no existen: {faltan or '-'}; sin responsable: {sin_resp or '-'}", f2)

        # CA-09
        registrados = set()
        if os.path.exists(self.registro):
            with open(self.registro, encoding="utf-8") as fh:
                registrados = {(x.get("evento"), x.get("ejecucion")) for x in map(json.loads, fh)
                               if x.get("resultado") == "rechazado"}
        ids_reg = {e for e, _ in registrados}
        no_reg = [ev["evento_id"] for ev, _ in rechazos if ev["evento_id"] not in ids_reg]
        todos = adm("GET", "/users?briefRepresentation=false&max=1000")
        claves = [atributo(u, "id_nebula") for u in todos] + [u.get("email", "") for u in todos]
        claves = [c for c in claves if c]
        dup = sorted({c for c in claves if claves.count(c) > 1})
        detalle = "; ".join(f"{ev['evento_id']} {ev['id_nebula']}: {m}" for ev, m in rechazos)
        self.anotar("CA-09", "eventos anomalos", not no_reg and not dup and len(todos) == len(historias),
                    f"{len(rechazos)} rechazados y registrados ({detalle}); {len(todos)} cuentas, ninguna duplicada"
                    if not no_reg and not dup else f"sin registrar: {no_reg or '-'}; duplicados: {dup or '-'}",
                    f"{f2}, auditoria.jsonl")

        # CA-02 y CA-04
        for tipo, ca, que in (("traslado", "CA-02", "traslado"), ("reincorporacion", "CA-04", "reincorporacion")):
            casos = [(ident, n, h) for ident, h in historias.items()
                     for n, (ev, _) in enumerate(h["pasos"]) if ev["tipo_evento"] == tipo]
            if not casos:
                self.anotar(ca, que, True, f"el CSV no contiene ningun {tipo}")
            for ident, n, h in casos:
                ev, despues = h["pasos"][n]
                antes = h["pasos"][n - 1][1]["departamento"] if n else "?"
                final = h["estado"]
                u = usuario(ident)
                g, rt = grupos(u), roles_token(u) if u["enabled"] else []
                esperado_g = [final["grupo"]] if final["grupo"] else []
                esperado_r = sorted(ROLES.get(final["grupo"], [])) if final["habilitada"] else []
                directos = [r["name"] for r in adm("GET", f"/users/{u['id']}/role-mappings/realm")
                            if not r["name"].startswith("default-roles-")]
                ok = g == esperado_g and rt == esperado_r and not directos
                texto = (f"{ev['evento_id']} {ident}: de {antes} a {despues['departamento']}. "
                         f"Ahora grupos {g or 'ninguno'}, roles {rt or 'ninguno'}")
                if final is not despues:
                    texto += f" (estado final tras eventos posteriores: {final['situacion']}, {final['grupo'] or 'sin grupo'})"
                if tipo == "reincorporacion" and final["habilitada"]:
                    acceso = intentar_login(u)
                    ok = ok and acceso in ("ENTRA", "Account is not fully set up")
                    texto += f". Inicio de sesion: {acceso}"
                if antes in ROLES and antes != final["grupo"]:
                    texto += f". Sin el rol {ROLES[antes][0]} de {antes}" if not set(ROLES[antes]) & set(rt) \
                        else f". CONSERVA el rol de {antes}"
                self.anotar(ca, que, ok, texto, f2)

        # CA-06
        tecnicas = [(i, h["estado"]) for i, h in historias.items() if h["estado"]["tipo_identidad"] == "cuenta_tecnica"]
        if not tecnicas:
            self.anotar("CA-06", "cuentas tecnicas", True, "el CSV no contiene cuentas tecnicas")
        for ident, _ in tecnicas:
            u = usuario(ident)
            doc = {a: atributo(u, a) for a in ("propietario", "finalidad", "fecha_revision")}
            acceso = intentar_login(u)
            ok = all(doc.values()) and not u["enabled"] and acceso != "ENTRA"
            self.anotar("CA-06", "cuenta tecnica", ok,
                        f"{ident}: propietario {doc['propietario'] or 'FALTA'}, finalidad "
                        f"'{doc['finalidad'] or 'FALTA'}', revision {doc['fecha_revision'] or 'FALTA'}; "
                        f"inicio de sesion: {acceso}")

        # R-03 (prorroga) y CA-05 (caducidad)
        activos = [(i, h["estado"]) for i, h in historias.items()
                   if h["estado"]["tipo_identidad"] == "tercero" and h["estado"]["situacion"] == "activa"]
        personas = {ap.normal(h["estado"]["nombre"]): h["estado"]["nombre"] for h in historias.values()
                    if h["estado"]["tipo_identidad"] == "persona" and h["estado"]["situacion"] == "activa"}
        con_patrocinador = [(i, e) for i, e in activos if ap.normal(e["patrocinador"]) in personas]
        if con_patrocinador:
            ident, e = con_patrocinador[0]
            otro = next(n for k, n in personas.items() if k != ap.normal(e["patrocinador"]))
            hoy = corte.isoformat()
            rc_a, s_a, fa = self.ejecutar("prorroga_no_patrocinador", "prorrogar.py", ident, "--patrocinador",
                                          otro, "--fecha", hoy, *comun)
            rc_b, _, fb = self.ejecutar("prorroga_patrocinador", "prorrogar.py", ident, "--patrocinador",
                                        e["patrocinador"], "--dias", "30", "--fecha", hoy, *comun)
            nueva = atributo(usuario(ident), "caducidad")
            esperada = (corte + dt.timedelta(days=30)).isoformat()
            self.anotar("R-03", "prorroga solo por el patrocinador", rc_a == 1 and rc_b == 0 and nueva == esperada,
                        f"{ident}: {otro} no puede prorrogar (rechazada); {e['patrocinador']} si, caducidad "
                        f"{e['caducidad']} -> {nueva}", f"{fa}, {fb}")
        else:
            self.anotar("R-03", "prorroga", True, "no hay terceros activos con patrocinador interno en el CSV")

        if not activos:
            self.anotar("CA-05", "caducidad de terceros", True, "no hay terceros activos que puedan caducar")
        else:
            ident = min(activos, key=lambda x: atributo(usuario(x[0]), "caducidad"))[0]
            u = usuario(ident)
            vence = atributo(u, "caducidad")
            antes = intentar_login(u)
            _, _, fc = self.ejecutar("caducidad", "aprovisionar.py", "--fecha", vence, *comun)
            u = usuario(ident)
            despues = intentar_login(u)
            ok = despues != "ENTRA" and not u["enabled"] and atributo(u, "situacion") == "caducada"
            self.anotar("CA-05", "tercero con la caducidad vencida", ok,
                        f"{ident} caduca el {vence}. Antes: {antes}. Despues de procesar esa fecha: "
                        f"{atributo(u, 'situacion')}, inicio de sesion: {despues}", fc)

        # R-02
        _, s_i, fi = self.ejecutar("inventario", "comprobar.py", "--todos")
        ok = "Sin propietario ni patrocinador: ninguna" in s_i and "Duplicadas: ninguna" in s_i
        self.anotar("R-02", "inventario de identidades", ok,
                    "ninguna identidad sin responsable y ninguna duplicada" if ok
                    else "hay identidades sin responsable o duplicadas", fi)

    def informe(self):
        pasan = sum(1 for f in self.filas if f[2])
        lineas = [f"# Batería de evidencias del aprovisionamiento", "",
                  f"- Ejecución: {self.marca.isoformat(timespec='seconds')} (UTC)",
                  f"- CSV: `{os.path.basename(self.csv)}`",
                  f"- Realm de pruebas: `{REALM}` (creado desde cero en esta ejecución)",
                  f"- Resultado: **{pasan} de {len(self.filas)} comprobaciones superadas**", "",
                  "| Criterio | Qué se comprueba | Resultado | Detalle | Evidencia | Hora (UTC) |",
                  "|---|---|---|---|---|---|"]
        for ca, que, ok, detalle, ev, hora in self.filas:
            lineas.append(f"| {ca} | {que} | {'PASA' if ok else 'FALLA'} | {detalle.replace('|', '/')} "
                          f"| {ev} | {hora[11:23]} |")
        lineas += ["", "Cada fichero de evidencia contiene la salida completa del comando, con su hora de "
                   "inicio y fin. `auditoria.jsonl` es el registro de auditoría de esta ejecución.", ""]
        with open(os.path.join(self.dir, "informe.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lineas))
        print(f"\n{pasan} de {len(self.filas)} comprobaciones superadas.")
        print(f"Informe y evidencias en: {self.dir}")
        return pasan == len(self.filas)


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    import argparse
    p = argparse.ArgumentParser(description="Bateria de evidencias (realm de pruebas aparte)")
    p.add_argument("--csv", default=os.path.join(RAIZ, "data", "rrhh_nebula_eventos.csv"))
    a = p.parse_args()
    b = Bateria(a.csv)
    b.preparar()
    b.correr()
    sys.exit(0 if b.informe() else 1)


if __name__ == "__main__":
    main()
