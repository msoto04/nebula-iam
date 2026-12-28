#!/usr/bin/env python3
"""R-07: verifica el cierre de sesion coordinado en los dos sentidos.

  python scripts/probar_cierre.py                     # los dos sentidos, una vez cada uno
  python scripts/probar_cierre.py --repeticiones 3

Usa una persona de prueba nueva en cada repeticion (alta por el aprovisionamiento normal,
y se borra al terminar). En cada sentido, la persona inicia sesion en Grafana a traves de
Keycloak, como un navegador, y despues:

  Grafana -> Keycloak  pulsa "Sign out" en Grafana. Se comprueba que Grafana la redirige a
                       Keycloak, que su sesion de Keycloak desaparece y que para volver a
                       entrar le pide de nuevo la contrasena (ya no hay inicio de sesion unico).
  Keycloak -> Grafana  cierra su sesion en Keycloak. Se cronometra cuanto tarda Grafana en
                       dejar de aceptar su sesion (lo hace el servicio "sincronizador").

Resultado en evidencias/cierre_<fecha y hora>/resultado.md.
Para medir la linea base sin el vigilante: docker compose stop sincronizador (y despues start).
"""
import argparse
import datetime as dt
import os
import sys
import threading
import time
import urllib.error

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
from medir_ventana import (GF, KC_PUBLICO, RAIZ, Error, adm, ahora, cerrar_en_grafana,  # noqa: E402
                           cerrar_en_keycloak, crear_persona, entorno_pruebas, entrar_grafana,
                           iso, limpiar, preparar_acceso, sigue_dentro)


def sesiones_kc(uid):
    return len(adm("GET", f"/users/{uid}/sessions"))


def pide_contrasena(op):
    """True si, al volver a Grafana, Keycloak pide usuario y contrasena (no hay sesion unica)."""
    try:
        pagina = op.open(GF + "/login/generic_oauth", timeout=20).read().decode(errors="replace")
    except urllib.error.HTTPError:
        return False
    return 'name="password"' in pagina


def sentido_grafana(n, carpeta, entorno):
    ident, email, uid = crear_persona(carpeta, f"G{n}", entorno)
    try:
        op = entrar_grafana(ident.lower(), preparar_acceso(uid))
        antes = sesiones_kc(uid)
        t0 = ahora()
        redirige = cerrar_en_grafana(op)
        t1 = ahora()
        despues, dentro, pide = sesiones_kc(uid), sigue_dentro(op), pide_contrasena(op)
        ok = redirige and despues == 0 and dentro is False and pide
        return {"sentido": "Grafana → Keycloak", "rep": n, "persona": ident, "inicio": iso(t0), "fin": iso(t1),
                "segundos": (t1 - t0).total_seconds(), "ok": ok,
                "detalle": (f"Grafana {'redirige' if redirige else 'NO redirige'} a Keycloak; sesiones en "
                            f"Keycloak {antes} → {despues}; Grafana {'rechaza' if dentro is False else 'ACEPTA'} "
                            f"la sesión; volver a entrar {'pide la contraseña' if pide else 'NO pide contraseña'}")}
    finally:
        limpiar(ident, email)


def sentido_keycloak(n, carpeta, entorno, a):
    ident, email, uid = crear_persona(carpeta, f"K{n}", entorno)
    try:
        op = entrar_grafana(ident.lower(), preparar_acceso(uid))
        sondeos, fin = [], threading.Event()

        def sondear():
            while not fin.is_set():
                t, ok = ahora(), sigue_dentro(op)
                sondeos.append((t, ok))
                if ok is False:
                    return
                fin.wait(a.sondeo)

        hilo = threading.Thread(target=sondear, daemon=True)
        hilo.start()
        time.sleep(1)
        t0 = ahora()
        cerrar_en_keycloak(op)
        t_kc = ahora()
        despues = sesiones_kc(uid)
        limite = time.time() + a.max
        aviso = time.time()
        while hilo.is_alive() and time.time() < limite:
            hilo.join(1)
            if time.time() - aviso >= 60:
                aviso = time.time()
                print(f"    ... Grafana sigue aceptando la sesión tras {int((ahora() - t0).total_seconds())} s",
                      flush=True)
        fin.set()
        hilo.join(5)
        corte = next((t for t, ok in sondeos if ok is False), None)
        ventana = (corte - t0).total_seconds() if corte else None
        return {"sentido": "Keycloak → Grafana", "rep": n, "persona": ident, "inicio": iso(t0),
                "fin": iso(corte) if corte else f"> {a.max} s", "segundos": ventana, "ok": corte is not None,
                "detalle": (f"sesiones en Keycloak tras el cierre: {despues} (cerradas a las {iso(t_kc)[11:23]}); "
                            + (f"Grafana deja de aceptar la sesión a los {ventana:.2f} s" if corte
                               else f"Grafana SIGUE aceptando la sesión tras {a.max} s"))}
    finally:
        limpiar(ident, email)


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="Cierre de sesion coordinado en los dos sentidos (R-07)")
    p.add_argument("--sentido", choices=("ambos", "grafana", "keycloak"), default="ambos")
    p.add_argument("--repeticiones", type=int, default=1)
    p.add_argument("--sondeo", type=float, default=0.2)
    p.add_argument("--max", type=int, default=900, help="segundos maximos de espera en Keycloak -> Grafana")
    a = p.parse_args()
    marca = dt.datetime.now(dt.timezone.utc)
    carpeta = os.path.join(RAIZ, "evidencias", "cierre_" + marca.strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(carpeta)
    entorno = entorno_pruebas(carpeta)

    filas = []
    for n in range(1, a.repeticiones + 1):
        for nombre, fn in (("grafana", lambda: sentido_grafana(n, carpeta, entorno)),
                           ("keycloak", lambda: sentido_keycloak(n, carpeta, entorno, a))):
            if a.sentido not in ("ambos", nombre):
                continue
            etiqueta = "Grafana → Keycloak" if nombre == "grafana" else "Keycloak → Grafana"
            print(f"\n{etiqueta}, repetición {n}", flush=True)
            try:
                f = fn()
            except (Error, urllib.error.URLError, OSError) as e:
                f = {"sentido": etiqueta, "rep": n, "persona": "-", "inicio": "", "fin": "", "segundos": None,
                     "ok": False, "detalle": f"ERROR: {e}"}
            filas.append(f)
            print(f"  {'OK   ' if f['ok'] else 'FALLA'} {f['detalle']}", flush=True)

    todo = all(f["ok"] for f in filas)
    lineas = ["# Cierre de sesión coordinado (R-07)", "",
              f"- Prueba: {marca.isoformat(timespec='seconds')} (UTC), Keycloak {KC_PUBLICO}, Grafana {GF}",
              "- Cada repetición usa una persona de prueba nueva que inicia sesión de verdad a través de Keycloak.",
              "- **Grafana → Keycloak:** la persona pulsa «Sign out» en Grafana (RP-Initiated Logout).",
              "- **Keycloak → Grafana:** la persona cierra su sesión en Keycloak; Grafana no implementa el cierre "
              "por back-channel y lo aplica el servicio «sincronizador».",
              f"- Resultado: **{'el cierre se propaga en los dos sentidos' if todo else 'HAY FALLOS'}**", "",
              "| Sentido | Rep. | Persona | Inicio | Fin | Segundos | Resultado | Detalle |",
              "|---|---|---|---|---|---|---|---|"]
    for f in filas:
        seg = f"{f['segundos']:.2f}" if f["segundos"] is not None else "-"
        lineas.append(f"| {f['sentido']} | {f['rep']} | {f['persona']} | {f['inicio'][11:23]} | "
                      f"{str(f['fin'])[11:23] or f['fin']} | {seg} | {'OK' if f['ok'] else 'FALLA'} | "
                      f"{f['detalle']} |")
    lineas += ["", "Horas en UTC. Las personas de prueba se borran al terminar; su alta y su registro de "
               "auditoría quedan en esta carpeta.", ""]
    with open(os.path.join(carpeta, "resultado.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lineas))
    print(f"\n{'El cierre se propaga en los dos sentidos.' if todo else 'HAY FALLOS.'}")
    print(f"Resultado en: {carpeta}")
    sys.exit(0 if todo else 1)


if __name__ == "__main__":
    main()
