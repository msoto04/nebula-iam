#!/usr/bin/env python3
"""R-05 y R-06: evidencias de la politica de contrasenas, del MFA y del bloqueo por fuerza bruta.

  python scripts/probar_autenticacion.py

Crea dos personas de prueba (alta por el aprovisionamiento normal; se borran al terminar)
y comprueba, con inicios de sesion reales en Grafana a traves de Keycloak:

  R-05 contrasenas  una de 14 caracteres se rechaza; una frase de 15 o mas, solo con
                    minusculas, se acepta (sin reglas de composicion); sin caducidad forzada.
  R-05 MFA          el primer acceso obliga a configurar el codigo TOTP; despues, con la
                    contrasena correcta pero sin codigo no se entra; con un codigo erroneo
                    tampoco; con el codigo correcto si.
  R-06              cinco contrasenas erroneas seguidas bloquean la cuenta; despues ni la
                    contrasena correcta sirve; Keycloak registra el bloqueo como evento.

Resultado en evidencias/autenticacion_<fecha y hora>/resultado.md, con los eventos de Keycloak.
"""
import datetime as dt
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import medir_ventana as mv  # noqa: E402
from medir_ventana import (GF, RAIZ, Error, adm, cerrar_en_grafana, cf, crear_persona,  # noqa: E402
                           entorno_pruebas, entrar_grafana, enviar, limpiar, preparar_acceso, sigue_dentro)


def ahora():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def poner_clave(uid, clave):
    """Intenta fijar la contrasena. Devuelve (aceptada, mensaje de Keycloak)."""
    cf.entrar()
    req = urllib.request.Request(
        f"{cf.KC}/admin/realms/{cf.REALM}/users/{uid}/reset-password", method="PUT",
        data=json.dumps({"type": "password", "value": clave, "temporary": False}).encode(),
        headers={"Authorization": "Bearer " + cf.TOKEN, "Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10)
        return True, "aceptada"
    except urllib.error.HTTPError as e:
        try:
            return False, json.loads(e.read()).get("error_description") or f"HTTP {e.code}"
        except ValueError:
            return False, f"HTTP {e.code}"


def navegador():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(
        http.cookiejar.CookieJar(mv.PoliticaLocal())))


def tiene_sesion(op):
    return any(c.name == "grafana_session" for h in op.handlers
               if isinstance(h, urllib.request.HTTPCookieProcessor) for c in h.cookiejar)


def pagina_login(op):
    return op.open(GF + "/login/generic_oauth", timeout=20).read().decode(errors="replace")


def eventos(uid, desde_ms):
    lista = adm("GET", f"/events?user={uid}&max=200")
    lista = sorted((e for e in lista if e["time"] >= desde_ms), key=lambda e: e["time"])
    return [(dt.datetime.fromtimestamp(e["time"] / 1000, dt.timezone.utc).isoformat(timespec="milliseconds"),
             e["type"], e.get("error") or "", e.get("ipAddress") or "") for e in lista]


class Prueba:
    def __init__(self):
        self.filas, self.secciones = [], []

    def anotar(self, req, que, ok, detalle):
        self.filas.append((req, que, ok, detalle, ahora()))
        print(f"  {'OK   ' if ok else 'FALLA'} {req:<5} {que}: {detalle}", flush=True)


def politica(p, uid):
    print("\nR-05: política de contraseñas", flush=True)
    pol = cf.pedir("GET", f"/admin/realms/{cf.REALM}")["passwordPolicy"] or ""
    corta = "corta-de-14-ch"
    frase = "caballo correcto bateria grapa"
    ok1, m1 = poner_clave(uid, corta)
    p.anotar("R-05", f"contraseña de {len(corta)} caracteres", not ok1, "rechazada: " + m1 if not ok1 else "ACEPTADA")
    ok2, m2 = poner_clave(uid, frase)
    p.anotar("R-05", f"frase de {len(frase)} caracteres, solo minúsculas y espacios", ok2,
             "aceptada: no se exigen mayúsculas, números ni símbolos" if ok2 else "rechazada: " + m2)
    prohibidas = [x for x in ("forceExpiredPasswordChange", "upperCase", "lowerCase", "digits", "specialChars")
                  if x in pol]
    p.anotar("R-05", "sin caducidad forzada ni reglas de composición", not prohibidas,
             f"política del realm: {pol}" + (f"; SOBRAN: {prohibidas}" if prohibidas else ""))


def mfa(p, ident, uid):
    print("\nR-05: segundo factor (TOTP)", flush=True)
    clave = preparar_acceso(uid)
    op = entrar_grafana(ident.lower(), clave)
    configurado = op.totp_secreto is not None
    ventana_uso = int(time.time()) // 30
    p.anotar("R-05", "primer acceso", configurado,
             "Keycloak obliga a configurar el código TOTP antes de entrar" if configurado
             else "NO pidió configurar el segundo factor")
    cerrar_en_grafana(op)

    nav = navegador()
    _, pagina = enviar(nav, pagina_login(nav), {"username": ident.lower(), "password": clave, "credentialId": ""})
    pide = 'name="otp"' in pagina
    p.anotar("R-05", "contraseña correcta, sin código", pide and not tiene_sesion(nav),
             "Keycloak pide el código y no da acceso" if pide and not tiene_sesion(nav) else "ENTRA sin segundo factor")
    if not (configurado and pide):
        return
    malo = "000000" if mv.totp(op.totp_secreto) != "000000" else "111111"
    _, pagina = enviar(nav, pagina, {"otp": malo})
    p.anotar("R-05", "código erróneo", not tiene_sesion(nav),
             "acceso denegado" if not tiene_sesion(nav) else "ENTRA con un código erróneo")
    while int(time.time()) // 30 <= ventana_uso:   # un código TOTP no puede reutilizarse
        time.sleep(1)
    enviar(nav, pagina, {"otp": mv.totp(op.totp_secreto)})
    dentro = tiene_sesion(nav) and sigue_dentro(nav)
    p.anotar("R-05", "contraseña y código correctos", bool(dentro),
             "entra en Grafana" if dentro else "NO entra")
    cerrar_en_grafana(nav)


def fuerza_bruta(p, ident, uid):
    print("\nR-06: bloqueo por fuerza bruta", flush=True)
    clave = preparar_acceso(uid)
    realm = cf.pedir("GET", f"/admin/realms/{cf.REALM}")
    limite = realm.get("failureFactor")
    nav = navegador()
    pagina = pagina_login(nav)
    for i in range(1, (limite or 5) + 1):
        _, pagina = enviar(nav, pagina, {"username": ident.lower(), "password": f"erronea-{i}-xxxxxxxxxx",
                                         "credentialId": ""})
        print(f"    {ahora()[11:23]}  intento {i} con contraseña errónea", flush=True)
        time.sleep(1.5)   # mas despacio que la deteccion de intentos demasiado rapidos
    estado = adm("GET", f"/attack-detection/brute-force/users/{uid}")
    p.anotar("R-06", f"{limite} intentos fallidos", bool(estado.get("disabled")),
             f"cuenta bloqueada temporalmente ({estado.get('numFailures')} fallos registrados)"
             if estado.get("disabled") else f"NO se bloquea ({estado})")
    _, pagina = enviar(nav, pagina, {"username": ident.lower(), "password": clave, "credentialId": ""})
    entra = 'name="otp"' in pagina or tiene_sesion(nav)
    p.anotar("R-06", "contraseña correcta durante el bloqueo", not entra,
             "acceso denegado" if not entra else "PASA (no está bloqueada)")
    espera = realm.get("waitIncrementSeconds")
    p.anotar("R-06", "tipo de bloqueo", not realm.get("permanentLockout"),
             f"temporal: {espera} s la primera vez, hasta {realm.get('maxFailureWaitSeconds')} s"
             if not realm.get("permanentLockout") else "permanente")


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    marca = dt.datetime.now(dt.timezone.utc)
    carpeta = os.path.join(RAIZ, "evidencias", "autenticacion_" + marca.strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(carpeta)
    entorno = entorno_pruebas(carpeta)
    p = Prueba()
    personas = []
    try:
        desde = int(time.time() * 1000)
        a = crear_persona(carpeta, "MFA", entorno)
        personas.append(a)
        politica(p, a[2])
        mfa(p, a[0], a[2])
        b = crear_persona(carpeta, "FB", entorno)
        personas.append(b)
        fuerza_bruta(p, b[0], b[2])
        ev = {ident: eventos(uid, desde) for ident, _, uid in personas}
        bloqueo = [e for e in ev[b[0]] if e[1] == "USER_DISABLED_BY_TEMPORARY_LOCKOUT"]
        p.anotar("R-06", "evento de bloqueo en Keycloak", bool(bloqueo),
                 f"USER_DISABLED_BY_TEMPORARY_LOCKOUT a las {bloqueo[0][0][11:23]}" if bloqueo
                 else "NO aparece el evento (¿eventos desactivados?)")
    except (Error, urllib.error.URLError, OSError) as e:
        p.anotar("-", "ejecución", False, f"ERROR: {e}")
        ev = {}
    finally:
        for ident, email, uid in personas:
            try:
                adm("DELETE", f"/attack-detection/brute-force/users/{uid}")
            except SystemExit:
                pass
            limpiar(ident, email)

    todo = all(f[2] for f in p.filas)
    lineas = ["# Autenticación: contraseñas, MFA y fuerza bruta (R-05 y R-06)", "",
              f"- Prueba: {marca.isoformat(timespec='seconds')} (UTC), contra {GF} y Keycloak {cf.KC}",
              "- Inicios de sesión reales en Grafana a través de Keycloak con dos personas de prueba, "
              "que se borran al terminar.",
              f"- Resultado: **{'todas las comprobaciones superadas' if todo else 'HAY FALLOS'}**", "",
              "| Requisito | Comprobación | Resultado | Detalle | Hora (UTC) |", "|---|---|---|---|---|"]
    for req, que, ok, detalle, hora in p.filas:
        lineas.append(f"| {req} | {que} | {'OK' if ok else 'FALLA'} | {detalle.replace('|', '/')} | {hora[11:23]} |")
    for ident, lista in ev.items():
        lineas += ["", f"## Eventos de Keycloak de {ident}", "", "| Hora (UTC) | Evento | Error | IP |",
                   "|---|---|---|---|"]
        lineas += [f"| {h[11:23]} | {t} | {e or '-'} | {ip} |" for h, t, e, ip in lista]
    lineas.append("")
    with open(os.path.join(carpeta, "resultado.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lineas))
    print(f"\n{'Todas las comprobaciones superadas.' if todo else 'HAY FALLOS.'}")
    print(f"Resultado en: {carpeta}")
    sys.exit(0 if todo else 1)


if __name__ == "__main__":
    main()
