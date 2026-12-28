#!/usr/bin/env python3
"""R-09 / CA-03: mide la ventana residual de acceso tras una baja.

  python scripts/medir_ventana.py --modo base      # sin cerrar la sesion de Grafana (linea base)
  python scripts/medir_ventana.py --modo mejora    # con el cierre de Grafana del aprovisionamiento
  python scripts/medir_ventana.py --modo mejora --repeticiones 3

En cada repeticion:
  1. Da de alta, por el aprovisionamiento normal, a una persona de prueba de Desarrollo.
  2. La hace entrar en Grafana como lo haria un navegador (OIDC con Keycloak).
  3. Consulta Grafana con esa sesion cada pocas decimas de segundo.
  4. Procesa su baja con el aprovisionamiento normal.
  5. Cronometra cuanto tiempo sigue Grafana respondiendo a esa sesion.
  6. Comprueba que un inicio de sesion nuevo ya no es posible.
  7. Borra la persona de prueba de Keycloak y de Grafana.

Ventana residual = desde que empieza a procesarse la baja hasta que la sesion deja
de funcionar. Resultados en evidencias/ventana_<modo>_<fecha y hora>/.
Si la sesion no se corta en --max segundos (15 min por defecto), se deja constancia.
"""
import argparse
import base64
import csv
import datetime as dt
import hashlib
import hmac
import html
import http.cookiejar
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
sys.path.insert(0, RAIZ)
import configurar as cf  # noqa: E402

GF = os.environ.get("GRAFANA_URL", "http://localhost:3000").rstrip("/")
KC_PUBLICO = os.environ.get("KC_URL", "http://localhost:8080").rstrip("/")
GF_AUTH = {"Authorization": "Basic " + base64.b64encode(
    (os.environ.get("GRAFANA_ADMIN_USER", "admin") + ":" +
     os.environ.get("GRAFANA_ADMIN_PASSWORD", "nebula-grafana-2026")).encode()).decode()}
CABECERA = ("evento_id,fecha_efecto,tipo_evento,id_nebula,nombre,email,departamento,departamento_destino,"
            "tipo_identidad,patrocinador,propietario,finalidad,fecha_revision,notas")


class Error(Exception):
    pass


def ahora():
    return dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.isoformat(timespec="milliseconds")


def adm(metodo, ruta, datos=None, admite404=False):
    cf.entrar()
    return cf.pedir(metodo, f"/admin/realms/{cf.REALM}{ruta}", datos, admite404=admite404)


def totp(secreto):
    """Codigo TOTP (RFC 6238, SHA-1, 6 digitos, 30 s), por si el realm exige configurar MFA."""
    m = hmac.new(secreto.encode(), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = m[-1] & 15
    return f"{(struct.unpack('>I', m[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def campos(pagina, etiqueta_form):
    """Campos ocultos y botones con nombre de un formulario, para reenviarlo tal cual."""
    datos = {}
    inicio = pagina.find(etiqueta_form)
    fin = pagina.find("</form>", inicio)
    for i in re.findall(r"<input\b[^>]*>", pagina[inicio:fin] if inicio >= 0 else ""):
        nombre = re.search(r'name="([^"]+)"', i)
        valor = re.search(r'value="([^"]*)"', i)
        tipo = re.search(r'type="([^"]+)"', i)
        if nombre and tipo and tipo.group(1) in ("hidden", "submit"):
            datos[nombre.group(1)] = html.unescape(valor.group(1)) if valor else ""
    return datos


def enviar(op, pagina, extra=None):
    """Envia el primer formulario de la pagina con sus campos ocultos mas 'extra'."""
    accion, etiqueta = formulario(pagina)
    if not accion:
        raise Error("la pagina no tiene formulario")
    if accion.startswith("/"):
        accion = urllib.parse.urljoin(KC_PUBLICO, accion)
    datos = dict(campos(pagina, etiqueta), **(extra or {}))
    try:
        r = op.open(accion, urllib.parse.urlencode(datos).encode(), timeout=20)
        return r.geturl(), r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:   # p. ej. la pagina final de Grafana sin sesion
        return e.url, e.read().decode(errors="replace")


def cerrar_en_keycloak(op):
    """El usuario cierra su sesion en Keycloak, con sus propias cookies (fin de sesion OIDC)."""
    url = (f"{KC_PUBLICO}/realms/{cf.REALM}/protocol/openid-connect/logout?client_id=grafana&"
           + urllib.parse.urlencode({"post_logout_redirect_uri": GF + "/login"}))
    pagina = op.open(url, timeout=20).read().decode(errors="replace")
    if "confirmLogout" in pagina:
        enviar(op, pagina)


class SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def cerrar_en_grafana(op):
    """El usuario pulsa 'Sign out' en Grafana. Devuelve True si Grafana le envia a Keycloak.
    Se mira la redireccion en si: si Grafana manda el id_token_hint, Keycloak cierra la
    sesion sin pantalla de confirmacion y devuelve al usuario a Grafana al instante."""
    jar = next(h.cookiejar for h in op.handlers if isinstance(h, urllib.request.HTTPCookieProcessor))
    directo = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), SinRedireccion())
    try:
        r = directo.open(GF + "/logout", timeout=20)
        destino = r.headers.get("Location", "")
    except urllib.error.HTTPError as e:
        destino = e.headers.get("Location", "") if e.code in (301, 302, 303, 307, 308) else ""
    if not destino:
        return False
    destino = urllib.parse.urljoin(GF + "/", destino)
    try:
        pagina = op.open(destino, timeout=20).read().decode(errors="replace")
    except urllib.error.HTTPError:
        pagina = ""
    if "confirmLogout" in pagina:
        enviar(op, pagina)
    return destino.startswith(KC_PUBLICO)


def formulario(pagina):
    m = re.search(r"<form\b[^>]*>", pagina)
    while m:
        etiqueta = m.group(0)
        accion = re.search(r'action="([^"]+)"', etiqueta)
        if accion:
            return html.unescape(accion.group(1)), etiqueta
        m = re.search(r"<form\b[^>]*>", pagina[m.end():])
    return None, ""


class PoliticaLocal(http.cookiejar.DefaultCookiePolicy):
    """Como un navegador: en localhost devuelve tambien las cookies marcadas como seguras,
    aunque la conexion sea http (Keycloak marca asi sus cookies de inicio de sesion)."""

    def return_ok_secure(self, cookie, request):
        return True


def preparar_acceso(uid):
    """Deja a la persona lista para un inicio de sesion de prueba: contrasena aleatoria
    y, si el realm exige MFA, un segundo factor nuevo que el propio script configura
    (se borra el anterior). Devuelve la contrasena, que no se guarda en ningun sitio."""
    clave = secrets.token_urlsafe(18) + "-Nb7"
    adm("PUT", f"/users/{uid}/reset-password", {"type": "password", "value": clave, "temporary": False})
    otp = [c for c in adm("GET", f"/users/{uid}/credentials") if c.get("type") == "otp"]
    for c in otp:
        adm("DELETE", f"/users/{uid}/credentials/{c['id']}")
    if otp:
        u = adm("GET", f"/users/{uid}")
        adm("PUT", f"/users/{uid}", {"requiredActions": sorted(set(u.get("requiredActions") or []) | {"CONFIGURE_TOTP"})})
    return clave


def entrar_grafana(usuario, clave):
    """Inicio de sesion en Grafana a traves de Keycloak, como un navegador.
    Devuelve un 'opener' con la cookie de sesion de Grafana."""
    jar = http.cookiejar.CookieJar(PoliticaLocal())
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    pagina = op.open(GF + "/login/generic_oauth", timeout=20).read().decode(errors="replace")
    accion, _ = formulario(pagina)
    if not accion or "login-actions" not in accion:
        raise Error("no aparece el formulario de inicio de sesion de Keycloak")
    r = op.open(accion, urllib.parse.urlencode({"username": usuario, "password": clave,
                                                 "credentialId": ""}).encode(), timeout=20)
    pagina = r.read().decode(errors="replace")
    # Si el realm exige configurar el segundo factor (persona B), se completa aqui.
    oculto = re.search(r'name="totpSecret"\s+value="([^"]+)"|value="([^"]+)"\s+name="totpSecret"', pagina)
    if oculto:
        secreto = oculto.group(1) or oculto.group(2)
        accion, _ = formulario(pagina)
        r = op.open(accion, urllib.parse.urlencode({"totp": totp(secreto), "totpSecret": secreto,
                                                     "userLabel": "medicion"}).encode(), timeout=20)
        pagina = r.read().decode(errors="replace")
    op.totp_secreto = secreto if oculto else None
    if not any(c.name == "grafana_session" for c in jar):
        bajo = pagina.lower()
        if 'name="otp"' in bajo:
            raise Error("Keycloak pide un segundo factor ya configurado que el script no conoce")
        if "account is disabled" in bajo or "desactivad" in bajo or "deshabilitad" in bajo:
            raise Error("Keycloak lo deniega: cuenta desactivada")
        if "invalid username or password" in bajo or "incorrect" in bajo:
            raise Error("Keycloak lo deniega: credenciales no validas")
        raise Error("Grafana no abrio sesion (Keycloak no completo el inicio de sesion)")
    return op


def sigue_dentro(op):
    """True si Grafana atiende la peticion con esa sesion."""
    try:
        r = op.open(GF + "/api/user", timeout=10)
        return "application/json" in r.headers.get("Content-Type", "") and "login" in json.loads(r.read())
    except urllib.error.HTTPError:
        return False
    except (OSError, ValueError):
        return None   # fallo de red: no cuenta


def gf(metodo, ruta):
    req = urllib.request.Request(GF + ruta, method=metodo, headers=GF_AUTH,
                                 data=b"" if metodo == "POST" else None)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            t = r.read().decode()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def aprovisionar(csv_ruta, entorno, salida):
    r = subprocess.run([sys.executable, os.path.join(AQUI, "aprovisionar.py"), "--csv", csv_ruta,
                        "--prorrogas", csv_ruta + ".ninguna"], env=entorno, capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    with open(salida, "a", encoding="utf-8") as fh:
        fh.write(f"\n=== {os.path.basename(csv_ruta)} (codigo {r.returncode}) ===\n{r.stdout}{r.stderr}")
    if r.returncode:
        raise Error(f"el aprovisionamiento fallo (codigo {r.returncode}); ver {os.path.basename(salida)}")


def entorno_pruebas(carpeta):
    """Variables para lanzar aprovisionar.py con su registro de auditoria en 'carpeta'."""
    secreto = os.environ.get("KC_SCIM_CLIENT_SECRET")
    ruta_env = os.path.join(RAIZ, ".env")
    if not secreto and os.path.exists(ruta_env):
        with open(ruta_env, encoding="utf-8-sig") as fh:
            for linea in fh:
                k, _, v = linea.strip().partition("=")
                if k == "KC_SCIM_CLIENT_SECRET":
                    secreto = v
    return dict(os.environ, KC_SCIM_CLIENT_SECRET=secreto or "",
                NEBULA_REGISTRO=os.path.join(carpeta, "auditoria.jsonl"), GRAFANA_URL=GF,
                PYTHONIOENCODING="utf-8")


def crear_persona(carpeta, etiqueta, entorno, departamento="Desarrollo"):
    """Alta de una persona de prueba por el aprovisionamiento normal. Devuelve (ident, email, uid)."""
    marca = ahora().strftime("%H%M%S")
    ident, email = f"N-9{marca}", f"prueba.{etiqueta.lower()}.{marca}@nebula.example"
    fila = (f"{etiqueta}-A,{dt.date.today().isoformat()},alta,{ident},Prueba {etiqueta},{email},"
            f"{departamento},,persona,,,,,prueba")
    ruta = os.path.join(carpeta, f"{etiqueta}_alta.csv")
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(CABECERA + "\n" + fila + "\n")
    aprovisionar(ruta, entorno, os.path.join(carpeta, f"{etiqueta}_aprovisionamiento.txt"))
    uid = adm("GET", "/users?" + urllib.parse.urlencode({"username": ident.lower(), "exact": "true"}))[0]["id"]
    time.sleep(1.1)   # identificadores distintos aunque se creen varias seguidas
    return ident, email, uid


def repeticion(n, modo, carpeta, a, entorno):
    marca = ahora()
    ident = f"N-9{marca.strftime('%H%M%S')}"
    email = f"prueba.ventana.{marca.strftime('%H%M%S')}@nebula.example"
    hoy = dt.date.today().isoformat()
    alta = f"V{n}-A,{hoy},alta,{ident},Prueba Ventana,{email},Desarrollo,,persona,,,,,medicion R-09"
    baja = f"V{n}-B,{hoy},baja,{ident},Prueba Ventana,{email},Desarrollo,,persona,,,,,medicion R-09"
    f1, f2 = os.path.join(carpeta, f"r{n}_alta.csv"), os.path.join(carpeta, f"r{n}_baja.csv")
    with open(f1, "w", encoding="utf-8") as fh:
        fh.write(CABECERA + "\n" + alta + "\n")
    with open(f2, "w", encoding="utf-8") as fh:
        fh.write(CABECERA + "\n" + alta + "\n" + baja + "\n")
    salida = os.path.join(carpeta, f"r{n}_aprovisionamiento.txt")
    sondeos = []
    print(f"\nRepeticion {n}: persona de prueba {ident}", flush=True)
    try:
        aprovisionar(f1, dict(entorno), salida)
        u = adm("GET", "/users?" + urllib.parse.urlencode({"username": ident.lower(), "exact": "true"}))[0]
        clave = preparar_acceso(u["id"])
        op = entrar_grafana(ident.lower(), clave)
        t_login = ahora()
        rol = json.loads(op.open(GF + "/api/user/orgs", timeout=10).read())[0]["role"]
        print(f"  {iso(t_login)}  sesion abierta en Grafana con rol {rol}", flush=True)

        fin = threading.Event()

        def sondear():
            while not fin.is_set():
                t, ok = ahora(), sigue_dentro(op)
                sondeos.append((t, ok))
                if ok is False:
                    return
                fin.wait(a.sondeo)

        hilo = threading.Thread(target=sondear, daemon=True)
        time.sleep(2)   # unos segundos de uso normal antes de la baja
        hilo.start()
        time.sleep(1)
        t_baja = ahora()
        print(f"  {iso(t_baja)}  se procesa la baja ({'sin' if modo == 'base' else 'con'} cierre de Grafana)",
              flush=True)
        ent = dict(entorno)
        if modo == "base":
            ent["GRAFANA_URL"] = ""
        aprovisionar(f2, ent, salida)
        t_fin_baja = ahora()
        limite = time.time() + a.max
        ultimo_aviso = time.time()
        while hilo.is_alive() and time.time() < limite:
            hilo.join(1)
            if time.time() - ultimo_aviso >= 60:
                ultimo_aviso = time.time()
                print(f"  ... sigue dentro tras {int((ahora() - t_baja).total_seconds())} s", flush=True)
        fin.set()
        hilo.join(5)
        cortes = [t for t, ok in sondeos if ok is False]
        dentro = [t for t, ok in sondeos if ok]
        t_corte = cortes[0] if cortes else None
        try:
            entrar_grafana(ident.lower(), clave)
            nuevo = "ENTRA (fallo de seguridad)"
        except Error as e:
            nuevo = "denegado (" + str(e).replace("Keycloak lo deniega: ", "") + ")"
        ventana = (t_corte - t_baja).total_seconds() if t_corte else None
        # Si el servicio sincronizador (R-07) estaba en marcha, tambien pudo cerrarla
        vigilante = None
        ruta_vig = os.path.join(RAIZ, "registros", "sesiones.jsonl")
        if os.path.exists(ruta_vig):
            with open(ruta_vig, encoding="utf-8") as fh:
                for x in map(json.loads, fh):
                    if x.get("email") == email and x.get("hora", "") >= iso(t_baja):
                        vigilante = x["hora"]
        if vigilante and modo == "base":
            print("  AVISO: esta sesión la cerró el servicio sincronizador (R-07), así que no es una línea base. "
                  "Para medirla sin ninguna defensa: docker compose stop sincronizador", flush=True)
        # Hora exacta del cierre segun el registro de auditoria del aprovisionamiento
        cierre = None
        reg = entorno["NEBULA_REGISTRO"]
        if os.path.exists(reg):
            with open(reg, encoding="utf-8") as fh:
                for x in map(json.loads, fh):
                    if x.get("evento") == f"V{n}-B" and x.get("resultado") == "aplicado":
                        cierre = x.get("sesiones_grafana_cerradas")
        print(f"  {iso(t_corte) if t_corte else '-':<29}  " + (
            f"Grafana deja de atender la sesion: ventana residual {ventana:.2f} s" if t_corte
            else f"la sesion SIGUE ACTIVA tras {a.max} s"), flush=True)
        print(f"  Inicio de sesion nuevo: {nuevo}", flush=True)
        return {"rep": n, "id": ident, "rol": rol, "login": iso(t_login), "baja": iso(t_baja),
                "fin_baja": iso(t_fin_baja), "ultimo_dentro": iso(dentro[-1]) if dentro else "-",
                "corte": iso(t_corte) if t_corte else f"> {a.max} s", "ventana": ventana,
                "cierre": cierre or "-", "vigilante": vigilante,
                "sondeos": len(sondeos), "nuevo_login": nuevo}
    finally:
        with open(os.path.join(carpeta, f"r{n}_sondeos.csv"), "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["hora_utc", "sesion_atendida"])
            w.writerows([(iso(t), {True: "si", False: "no", None: "error de red"}[ok]) for t, ok in sondeos])
        limpiar(ident, email)


def limpiar(ident, email):
    """Borra la persona de prueba: no debe quedar en el inventario de la demo."""
    try:
        for u in adm("GET", "/users?" + urllib.parse.urlencode({"username": ident.lower(), "exact": "true"})):
            adm("DELETE", f"/users/{u['id']}")
        g = gf("GET", "/api/users/lookup?" + urllib.parse.urlencode({"loginOrEmail": email}))
        if g:
            gf("DELETE", f"/api/admin/users/{g['id']}")
    except Exception as e:   # la medicion ya esta hecha; solo se avisa
        print(f"  Aviso: no se pudo borrar la persona de prueba {ident}: {e}")


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="Mide la ventana residual tras una baja (R-09)")
    p.add_argument("--modo", choices=("base", "mejora"), required=True)
    p.add_argument("--repeticiones", type=int, default=1)
    p.add_argument("--sondeo", type=float, default=0.2, help="segundos entre consultas a Grafana")
    p.add_argument("--max", type=int, default=900, help="segundos maximos de espera por repeticion")
    a = p.parse_args()

    inicio = ahora()
    carpeta = os.path.join(RAIZ, "evidencias", f"ventana_{a.modo}_{inicio.strftime('%Y%m%dT%H%M%SZ')}")
    os.makedirs(carpeta)
    entorno = entorno_pruebas(carpeta)
    exp = adm("GET", "")
    contexto = (f"Vigencia del token de acceso en Keycloak: {exp.get('accessTokenLifespan')} s; "
                f"inactividad maxima de sesion: {exp.get('ssoSessionIdleTimeout')} s")
    print(f"Modo: {a.modo}. {contexto}", flush=True)

    resultados = []
    for n in range(1, a.repeticiones + 1):
        try:
            resultados.append(repeticion(n, a.modo, carpeta, a, entorno))
        except (Error, urllib.error.URLError, OSError) as e:
            print(f"  ERROR en la repeticion {n}: {e}")
            resultados.append({"rep": n, "error": str(e)})

    validas = [r["ventana"] for r in resultados if r.get("ventana") is not None]
    lineas = [f"# Ventana residual tras una baja ({'línea base' if a.modo == 'base' else 'con la mejora'})", "",
              f"- Medición: {iso(inicio)} (UTC)",
              f"- Modo: **{a.modo}** — " + ("la baja cierra solo las sesiones de Keycloak" if a.modo == "base"
                                             else "la baja cierra las sesiones de Keycloak y de Grafana"),
              f"- {contexto}",
              f"- Consulta a Grafana cada {a.sondeo} s; espera máxima {a.max} s", ""]
    if validas:
        lineas.append(f"**Ventana residual: mínima {min(validas):.2f} s, máxima {max(validas):.2f} s, "
                      f"media {sum(validas) / len(validas):.2f} s ({len(validas)} de {len(resultados)} repeticiones).**")
    else:
        lineas.append(f"**La sesión no se cortó en ninguna repetición dentro de {a.max} s.**")
    lineas += ["", "| Rep. | Persona | Rol | Sesión abierta | Inicio de la baja | Fin de la baja "
               "| Cierre en Grafana (registro) | Última respuesta | Primer rechazo | Ventana (s) | Inicio de sesión nuevo |",
               "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in resultados:
        if "error" in r:
            lineas.append(f"| {r['rep']} | ERROR: {r['error']} ||||||||||")
        else:
            v = f"{r['ventana']:.2f}" if r["ventana"] is not None else f"> {a.max}"
            lineas.append(f"| {r['rep']} | {r['id']} | {r['rol']} | {r['login'][11:23]} | {r['baja'][11:23]} | "
                          f"{r['fin_baja'][11:23]} | {r['cierre'][11:23] or '-'} | {r['ultimo_dentro'][11:23]} | {r['corte'][11:23]} | {v} | "
                          f"{r['nuevo_login']} |")
    if any(r.get("vigilante") for r in resultados) and a.modo == "base":
        lineas += ["", "**Aviso:** el servicio sincronizador (R-07) estaba en marcha y cerró la sesión, así que esta "
                   "medición no es una línea base sin defensas. Para obtenerla: `docker compose stop sincronizador`, "
                   "medir y `docker compose start sincronizador`."]
    lineas += ["", "La ventana va desde que empieza a procesarse la baja hasta la primera consulta que Grafana "
               "rechaza; su precisión es el intervalo entre consultas. Sin cierre en Grafana, la sesión "
               "solo cae cuando Grafana comprueba de nuevo el token de Keycloak y no puede renovarlo.",
               "", "Horas en UTC. Cada repetición tiene al lado su registro de consultas (`rN_sondeos.csv`), "
               "la salida del aprovisionamiento y el registro de auditoría con la hora exacta de cada "
               "cierre de sesión.", ""]
    with open(os.path.join(carpeta, "resultado.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lineas))
    print("\n" + lineas[7 if validas else 7])
    print(f"Resultado y evidencias en: {carpeta}")
    sys.exit(0 if len(validas) == len(resultados) else 1)


if __name__ == "__main__":
    main()
