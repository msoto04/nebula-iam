#!/usr/bin/env python3
"""R-03: el patrocinador prorroga el acceso de un tercero.

  python scripts/prorrogar.py N-2002 --patrocinador "Marta Vidal"
  python scripts/prorrogar.py N-2002 --patrocinador "Marta Vidal" --dias 30 --fecha 2026-12-28

Comprueba las reglas, con el estado real de Keycloak, antes de anotar nada: solo el patrocinador actual, que debe ser
una persona activa; nunca a un tercero de baja; como maximo 90 dias desde la
concesion. Si se cumplen, anade la prorroga a data/prorrogas.csv y ejecuta el
aprovisionamiento, que la aplica en Keycloak y la deja en el registro de auditoria.
"""
import argparse
import csv
import datetime as dt
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aprovisionar as ap  # noqa: E402


def main():
    for flujo in (sys.stdout, sys.stderr):
        flujo.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="Prorroga el acceso de un tercero (R-03)")
    p.add_argument("id_nebula")
    p.add_argument("--patrocinador", required=True, help="nombre de quien la concede")
    p.add_argument("--dias", type=int, default=ap.DIAS_TERCEROS, help="dias desde hoy (max. 90)")
    p.add_argument("--fecha", type=ap.fecha, default=dt.date.today(), help="fecha de concesion")
    p.add_argument("--motivo", default="")
    p.add_argument("--csv", default=os.path.join(ap.RAIZ, "data", "rrhh_nebula_eventos.csv"))
    p.add_argument("--prorrogas", default=ap.PRORROGAS)
    a = p.parse_args()

    ahora = dt.datetime.now(dt.timezone.utc)
    nueva = {"evento_id": "PRR-" + ahora.strftime("%Y%m%d%H%M%S"),
             "fecha_efecto": a.fecha.isoformat(), "id_nebula": a.id_nebula.upper(),
             "patrocinador": a.patrocinador.strip(),
             "nueva_caducidad": (a.fecha + dt.timedelta(days=a.dias)).isoformat(),
             "motivo": a.motivo}

    # Simulacion con la nueva prorroga: si la rechazaria el aprovisionamiento, no se anota.
    rechazos = []
    eventos, _ = ap.leer_csv(a.csv, lambda ev, m: rechazos.append((ev, str(m))))
    tmp = a.prorrogas + ".tmp"
    filas = []
    if os.path.exists(a.prorrogas):
        with open(a.prorrogas, encoding="utf-8-sig", newline="") as fh:
            filas = list(csv.DictReader(fh))
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, ap.COLUMNAS_PRORROGA)
        w.writeheader()
        w.writerows(filas + [nueva])
    rechazos.clear()
    try:
        eventos += ap.leer_prorrogas(tmp, lambda ev, m: rechazos.append((ev, str(m))))
        eventos.sort(key=lambda e: (e["fecha"], e["orden"]))
        kc = ap.Keycloak(os.environ.get("KC_URL", "http://localhost:8080"),
                         os.environ.get("KC_REALM", "nebula"),
                         os.environ.get("KC_SCIM_CLIENT_ID", "conector-scim"), ap.secreto())
        ap.planificar(eventos, a.fecha, kc, lambda ev, m: rechazos.append((ev, str(m))))
    finally:
        os.remove(tmp)
    mio = [m for ev, m in rechazos if ev["evento_id"] == nueva["evento_id"]]
    registrar = ap.Registro(True)
    if mio:
        registrar("prorroga_rechazada", **nueva, rechazo=mio[0])
        print(f"PRORROGA RECHAZADA: {mio[0]}")
        sys.exit(1)

    os.makedirs(os.path.dirname(a.prorrogas), exist_ok=True)
    nuevo_fichero = not os.path.exists(a.prorrogas)
    with open(a.prorrogas, "a", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, ap.COLUMNAS_PRORROGA)
        if nuevo_fichero:
            w.writeheader()
        w.writerow(nueva)
    registrar("prorroga_concedida", **nueva)
    print(f"Prorroga {nueva['evento_id']}: {nueva['id_nebula']} hasta el {nueva['nueva_caducidad']}, "
          f"concedida por {nueva['patrocinador']}.\n")
    r = subprocess.run([sys.executable, os.path.join(ap.RAIZ, "scripts", "aprovisionar.py"),
                        "--csv", a.csv, "--prorrogas", a.prorrogas, "--fecha", a.fecha.isoformat()])
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
