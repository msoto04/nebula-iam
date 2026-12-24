#!/usr/bin/env python3
"""Aprovisiona Keycloak a partir del CSV de eventos de RR. HH. de Nebula.

  python scripts/aprovisionar.py --simular            # valida el CSV sin tocar Keycloak
  python scripts/aprovisionar.py                      # aplica lo vigente a dia de hoy
  python scripts/aprovisionar.py --todo               # el CSV entero, incluidas fechas futuras
  python scripts/aprovisionar.py --fecha 2026-12-30   # como si hoy fuera esa fecha
  python scripts/aprovisionar.py --csv otro.csv --todo
  python scripts/aprovisionar.py --todo --fallar-en EVT-013   # corta a mitad de ese evento

Las prorrogas de terceros (R-03) no vienen de RR. HH.: las concede el patrocinador con
scripts/prorrogar.py, que las anota en data/prorrogas.csv. Se procesan como un evento
mas, en orden de fecha, junto con los del CSV.

El sistema no retrocede en el tiempo: si Keycloak ya refleja una fecha posterior a la
de corte pedida (por ejemplo, tras probar una caducidad con --fecha), se usa esa fecha.

Funcionamiento, en tres fases:
  1. leer_csv()  valida el formato y ordena por fecha de efecto.
  2. planificar() recorre los eventos y calcula el estado que debe dejar cada uno;
     los anomalos se rechazan sin detener a los demas.
  3. aplicar()   compara cada cuenta con su historia y ejecuta solo lo que falta.
Cada cuenta guarda en Keycloak la huella del ultimo evento aplicado, y se escribe
al final de cada evento. Si el proceso muere a medias, la cuenta no coincide con
ningun punto de su historia y la siguiente ejecucion la lleva al estado final.

Salida: 0 = procesado (los rechazos son errores gestionados), 1 = fallo tecnico
en alguna cuenta, 2 = no se pudo ejecutar.
"""
import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTRO = os.environ.get("NEBULA_REGISTRO") or os.path.join(RAIZ, "registros", "auditoria.jsonl")
PRORROGAS = os.path.join(RAIZ, "data", "prorrogas.csv")
COLUMNAS_PRORROGA = ("evento_id", "fecha_efecto", "id_nebula", "patrocinador", "nueva_caducidad", "motivo")

DEPARTAMENTOS = ("Sistemas", "Desarrollo", "Auditoría")   # matriz de acceso
GRUPO_TERCEROS = "Terceros"            # solo lectura, sea cual sea su departamento
GRUPO_TECNICAS = "Cuentas técnicas"    # inventario, sin acceso
DIAS_TERCEROS = 90
PROPIETARIO_PERSONAS = "RR. HH."       # responsable del ciclo de vida de las personas

TIPOS_EVENTO = ("alta", "traslado", "baja", "reincorporacion", "modificacion")
TIPOS_IDENTIDAD = ("persona", "tercero", "cuenta_tecnica")
COLUMNAS = ("evento_id", "fecha_efecto", "tipo_evento", "id_nebula", "nombre", "email",
            "departamento", "departamento_destino", "tipo_identidad", "patrocinador",
            "propietario", "finalidad", "fecha_revision")
# Datos que se guardan como atributos de la cuenta (los declara configurar.py).
ATRIBUTOS = ("id_nebula", "tipo_identidad", "situacion", "departamento", "patrocinador",
             "propietario", "finalidad", "fecha_revision", "caducidad", "ultimo_evento")

S_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
S_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


class ErrorKeycloak(Exception):
    pass


class Rechazo(Exception):
    pass


def fatal(texto):
    print("ERROR: " + texto, file=sys.stderr)
    sys.exit(2)


def normal(texto):
    t = unicodedata.normalize("NFKD", texto or "").encode("ascii", "ignore").decode()
    return "_".join(t.lower().split())


def fecha(texto):
    return dt.datetime.strptime(texto, "%Y-%m-%d").date()


class Registro:
    """Una linea JSON por hecho, con marca de tiempo UTC (evidencia de auditoria)."""

    def __init__(self, activo):
        self.fh = None
        self.ejecucion = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        if activo:
            os.makedirs(os.path.dirname(REGISTRO), exist_ok=True)
            self.fh = open(REGISTRO, "a", encoding="utf-8")

    def __call__(self, resultado, **datos):
        if self.fh:
            marca = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")
            self.fh.write(json.dumps({"hora": marca, "ejecucion": self.ejecucion,
                                      "resultado": resultado, **datos}, ensure_ascii=False) + "\n")
            self.fh.flush()


# ------------------------------------------------------------- 1. leer el CSV

def leer_csv(ruta, rechazar):
    try:
        with open(ruta, "rb") as fh:
            datos = fh.read()
    except OSError as e:
        fatal(f"no puedo leer el CSV: {e}")
    try:
        texto = datos.decode("utf-8-sig")
    except UnicodeDecodeError:
        texto = datos.decode("cp1252")
    cabecera = texto.split("\n", 1)[0]
    lector = csv.DictReader(io.StringIO(texto, newline=""), delimiter=max(",;", key=cabecera.count))
    lector.fieldnames = [normal(c) for c in lector.fieldnames or []]
    faltan = [c for c in COLUMNAS if c not in lector.fieldnames]
    if faltan:
        fatal(f"al CSV le faltan columnas: {', '.join(faltan)}")

    eventos, vistos, filas = [], set(), 0
    for fila in lector:
        filas += 1
        ev = {c: (fila.get(c) or "").strip() for c in COLUMNAS}
        ev["id_nebula"] = ev["id_nebula"].upper()
        ev["email"] = ev["email"].lower()
        ev["tipo_evento"] = normal(ev["tipo_evento"])
        ev["tipo_identidad"] = normal(ev["tipo_identidad"])
        ev["orden"] = filas
        ev["huella"] = ev["evento_id"] + ":" + hashlib.sha256(
            "|".join(ev[c] for c in COLUMNAS).encode()).hexdigest()[:12]
        try:
            if not ev["id_nebula"]:
                raise Rechazo("falta id_nebula")
            if ev["tipo_evento"] not in TIPOS_EVENTO:
                raise Rechazo(f"tipo de evento desconocido: {ev['tipo_evento']!r}")
            try:
                ev["fecha"] = fecha(ev["fecha_efecto"])
            except ValueError:
                raise Rechazo(f"fecha de efecto no valida: {ev['fecha_efecto']!r}")
            if ev["huella"] in vistos:
                raise Rechazo("evento repetido en el fichero")
        except Rechazo as e:
            rechazar(ev, e)
            continue
        vistos.add(ev["huella"])
        eventos.append(ev)
    eventos.sort(key=lambda e: e["fecha"])   # estable: a igual fecha, orden del fichero
    return eventos, filas


def leer_prorrogas(ruta, rechazar):
    """Prorrogas concedidas por patrocinadores, como eventos de tipo 'prorroga'."""
    if not os.path.exists(ruta):
        return []
    with open(ruta, encoding="utf-8-sig", newline="") as fh:
        filas = list(csv.DictReader(fh))
    eventos = []
    for n, fila in enumerate(filas, 1):
        ev = {c: "" for c in COLUMNAS}
        ev.update({c: (fila.get(c) or "").strip() for c in COLUMNAS_PRORROGA})
        ev["id_nebula"] = ev["id_nebula"].upper()
        ev.update(tipo_evento="prorroga", orden=100000 + n,
                  huella=ev["evento_id"] + ":" + hashlib.sha256(
                      "|".join(ev[c] for c in COLUMNAS_PRORROGA).encode()).hexdigest()[:12])
        try:
            exigir(ev, "evento_id", "id_nebula", "patrocinador", "nueva_caducidad")
            try:
                ev["fecha"] = fecha(ev["fecha_efecto"])
                fecha(ev["nueva_caducidad"])
            except ValueError:
                raise Rechazo("fecha no valida en la prorroga")
        except Rechazo as e:
            rechazar(ev, e)
            continue
        eventos.append(ev)
    return eventos


# -------------------------------------------- 2. planificar: reglas de negocio

def departamento_valido(texto, campo="departamento"):
    if not texto:
        raise Rechazo(f"registro incompleto: falta {campo}")
    for d in DEPARTAMENTOS:
        if normal(d) == normal(texto):
            return d
    raise Rechazo(f"departamento inexistente en la matriz de acceso: {texto}")


def exigir(datos, *campos):
    faltan = [c for c in campos if not datos[c]]
    if faltan:
        raise Rechazo("registro incompleto: falta " + ", ".join(faltan))


def completar(estado, ev):
    """Deriva del tipo de identidad el grupo, el acceso y la caducidad."""
    tipo, activa = estado["tipo_identidad"], estado["situacion"] == "activa"
    estado["habilitada"] = activa and tipo != "cuenta_tecnica"
    if not activa:
        estado["grupo"] = ""
    elif tipo == "persona":
        estado["grupo"] = estado["departamento"]
    else:
        estado["grupo"] = GRUPO_TERCEROS if tipo == "tercero" else GRUPO_TECNICAS
    # RR. HH. responde del correo corporativo de su personal. El de los terceros es
    # externo y el de las cuentas tecnicas no existe: no se dan por verificados.
    estado["correo_verificado"] = tipo == "persona"
    estado["ultimo_evento"] = ev["huella"]
    estado["fecha_ultimo_evento"] = str(ev["fecha"])
    return estado


def transicion(previo, ev):
    """Estado que deja el evento, o Rechazo si es anomalo. Es una funcion pura."""
    tipo = ev["tipo_evento"]
    situacion = previo["situacion"] if previo else None
    if tipo == "alta":
        if previo:
            raise Rechazo("alta duplicada: la identidad ya existe" +
                          ("" if situacion == "activa" else " (procede una reincorporacion)"))
        if ev["tipo_identidad"] not in TIPOS_IDENTIDAD:
            raise Rechazo(f"tipo de identidad no valido: {ev['tipo_identidad']!r}")
        n = {c: ev[c] for c in ("id_nebula", "tipo_identidad", "nombre", "email", "departamento",
                                "patrocinador", "propietario", "finalidad", "fecha_revision")}
        n.update(situacion="activa", caducidad="")
        if n["tipo_identidad"] == "cuenta_tecnica":
            exigir(n, "propietario", "finalidad", "fecha_revision")
            n["nombre"] = n["nombre"] or f"{n['id_nebula']} cuenta técnica"
            # Keycloak exige correo; .invalid es un dominio reservado que nunca recibe nada.
            n["email"] = n["email"] or f"{n['id_nebula'].lower()}@cuentas-tecnicas.invalid"
        else:
            exigir(n, "nombre", "email")
            n["departamento"] = departamento_valido(n["departamento"])
        if n["tipo_identidad"] == "persona":
            n["propietario"] = n["propietario"] or PROPIETARIO_PERSONAS
    else:
        if not previo:
            raise Rechazo(f"{tipo} sin alta previa")
        if ev["tipo_identidad"] and ev["tipo_identidad"] != previo["tipo_identidad"]:
            raise Rechazo(f"tipo de identidad {ev['tipo_identidad']!r} no coincide con "
                          f"el del alta ({previo['tipo_identidad']})")
        n = dict(previo)
        if tipo == "traslado":
            if situacion != "activa":
                raise Rechazo(f"traslado de una identidad en situacion de {situacion}")
            if n["tipo_identidad"] == "cuenta_tecnica":
                exigir(ev, "departamento_destino")
                n["departamento"] = ev["departamento_destino"]
            else:
                n["departamento"] = departamento_valido(ev["departamento_destino"], "departamento_destino")
        elif tipo == "prorroga":
            if n["tipo_identidad"] != "tercero":
                raise Rechazo("solo se prorrogan terceros")
            if situacion == "baja":
                raise Rechazo("prorroga de un tercero de baja: procede una reincorporacion")
            if normal(ev["patrocinador"]) != normal(n["patrocinador"]):
                raise Rechazo(f"solo puede prorrogar su patrocinador actual ({n['patrocinador']})")
            nueva = fecha(ev["nueva_caducidad"])
            if nueva > ev["fecha"] + dt.timedelta(days=DIAS_TERCEROS):
                raise Rechazo(f"una prorroga no puede superar {DIAS_TERCEROS} dias desde su concesion")
            if nueva <= ev["fecha"]:
                raise Rechazo("la nueva caducidad debe ser posterior a la fecha de concesion")
            if n["caducidad"] and nueva < fecha(n["caducidad"]):
                raise Rechazo(f"la prorroga acortaria el acceso (caduca el {n['caducidad']})")
            n["caducidad"], n["situacion"] = nueva.isoformat(), "activa"
        elif tipo == "baja":
            if situacion == "baja":
                raise Rechazo("la identidad ya estaba de baja")
            n["situacion"] = "baja"
        else:   # reincorporacion y modificacion actualizan los datos informados
            if tipo == "reincorporacion":
                if situacion == "activa":
                    raise Rechazo("reincorporacion de una identidad activa")
                n["situacion"] = "activa"
                if n["tipo_identidad"] != "cuenta_tecnica":
                    n["departamento"] = departamento_valido(ev["departamento"])
            for c in ("nombre", "email", "patrocinador", "propietario", "finalidad", "fecha_revision"):
                n[c] = ev[c] or n[c]
    if n["fecha_revision"]:
        try:
            fecha(n["fecha_revision"])
        except ValueError:
            raise Rechazo(f"fecha de revision no valida: {n['fecha_revision']!r}")
    if n["tipo_identidad"] == "tercero":
        exigir(n, "patrocinador")
        if tipo in ("alta", "reincorporacion"):
            n["caducidad"] = (ev["fecha"] + dt.timedelta(days=DIAS_TERCEROS)).isoformat()
    return completar(n, ev)


def planificar(eventos, corte, kc, rechazar):
    """Devuelve {id: {"pasos": [(evento, estado)], "sembrada": bool}}."""
    historias, correos, huellas, altas, clave = {}, {}, {}, set(), {}
    for ev in eventos:
        huellas.setdefault(ev["id_nebula"], set()).add(ev["huella"])
        clave[ev["huella"]] = (ev["fecha"], ev["orden"])
        if ev["tipo_evento"] == "alta":
            altas.add(ev["id_nebula"])

    def caducar(h, hasta):
        e = h["estado"]
        if e and e["situacion"] == "activa" and e["caducidad"] and fecha(e["caducidad"]) <= hasta:
            cad = {"evento_id": "CADUCIDAD", "tipo_evento": "caducidad", "id_nebula": e["id_nebula"],
                   "fecha": fecha(e["caducidad"]), "huella": "CADUCIDAD:" + e["caducidad"],
                   "orden": 0}
            h["estado"] = completar(dict(e, situacion="caducada"), cad)
            h["pasos"].append((cad, h["estado"]))

    for ev in eventos:
        if ev["fecha"] > corte:
            continue
        ident = ev["id_nebula"]
        h = historias.get(ident)
        if h is None:
            h = historias[ident] = {"pasos": [], "estado": None, "sembrada": False, "hasta": None}
            actual = kc.leer(ident) if kc else None
            ultimo = actual["ultimo_evento"] if actual else ""
            if ultimo in huellas[ident] and ident in altas:
                pass   # este fichero tiene su historia completa: se rehace y se corrigen desvios
            elif ultimo in huellas[ident]:
                # Su alta vino en otro fichero y este ya se aplico hasta 'ultimo'.
                h.update(estado=actual, sembrada=True, hasta=clave[ultimo])
            elif ultimo:
                # Su ultimo cambio vino de otro fichero: se parte de Keycloak y solo se
                # aplican los eventos posteriores. Asi nunca se deshace, por ejemplo,
                # una baja procesada con otro CSV.
                f = actual.get("fecha_ultimo_evento") or (
                    ultimo.split(":", 1)[1] if ultimo.startswith("CADUCIDAD:") else "")
                if f or ev["tipo_evento"] != "alta":
                    h.update(estado=actual, sembrada=True,
                             hasta=(fecha(f), float("inf")) if f else None)
        if h["hasta"] and (ev["fecha"], ev["orden"]) <= h["hasta"]:
            continue   # ya aplicado o superado por un cambio posterior
        caducar(h, ev["fecha"])
        try:
            if ev["tipo_evento"] == "prorroga":
                quien = [x["estado"] for x in historias.values()
                         if x["estado"] and x["estado"]["tipo_identidad"] == "persona"
                         and normal(x["estado"]["nombre"]) == normal(ev["patrocinador"])]
                if not quien and kc:   # persona dada de alta en otro fichero
                    quien = [{"situacion": "activa"}] if normal(ev["patrocinador"]) in kc.personas_activas() else []
                if not quien or quien[0]["situacion"] != "activa":
                    raise Rechazo(f"{ev['patrocinador']} no es una persona activa de Nébula: "
                                  "no puede conceder prorrogas")
            nuevo = transicion(h["estado"], ev)
            if nuevo["email"] and correos.get(nuevo["email"], ident) != ident:
                raise Rechazo(f"el correo ya pertenece a {correos[nuevo['email']]}")
        except Rechazo as e:
            rechazar(ev, e)
            continue
        if nuevo["email"]:
            correos[nuevo["email"]] = ident
        h["estado"] = nuevo
        h["pasos"].append((ev, nuevo))
    for h in historias.values():
        caducar(h, corte)
    return {i: h for i, h in historias.items() if h["pasos"]}


# ------------------------------------------------------------- 3. Keycloak

class Grafana:
    """R-09: cierra en Grafana las sesiones de quien cambia de situacion o de permisos.
    Cerrar la sesion de Keycloak no basta: Grafana tiene su propia sesion, que sigue viva
    aunque la cuenta de Keycloak ya este desactivada."""

    def __init__(self, url):
        self.url = url.rstrip("/")
        clave = (os.environ.get("GRAFANA_ADMIN_USER", "admin") + ":" +
                 os.environ.get("GRAFANA_ADMIN_PASSWORD", "nebula-grafana-2026"))
        self.cab = {"Authorization": "Basic " + __import__("base64").b64encode(clave.encode()).decode()}

    def _pedir(self, metodo, ruta):
        req = urllib.request.Request(self.url + ruta, method=metodo, headers=self.cab,
                                     data=b"" if metodo == "POST" else None)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                t = r.read().decode()
                return json.loads(t) if t else {}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise OSError(f"Grafana respondio {e.code} en {ruta}")

    def cerrar_sesiones(self, *nombres):
        """Revoca todas las sesiones del usuario. Devuelve cuantas tenia, o None si nunca entro."""
        for n in nombres:
            if not n:
                continue
            u = self._pedir("GET", "/api/users/lookup?" + urllib.parse.urlencode({"loginOrEmail": n}))
            if u:
                tokens = self._pedir("GET", f"/api/admin/users/{u['id']}/auth-tokens") or []
                self._pedir("POST", f"/api/admin/users/{u['id']}/logout")
                return len(tokens)
        return None


class Keycloak:
    """SCIM para cuentas y grupos. La API de administracion, para lo que SCIM no
    cubre en 26.6: atributos propios, roles directos y cierre de sesiones."""

    def __init__(self, url, realm, cliente, secreto):
        self.url, self.realm = url.rstrip("/"), realm
        self.cred = {"grant_type": "client_credentials", "client_id": cliente, "client_secret": secreto}
        self.token, self.grupos = None, {}
        self.grafana = None

    def _http(self, metodo, url, cuerpo, cabeceras):
        try:
            with urllib.request.urlopen(urllib.request.Request(
                    url, data=cuerpo, method=metodo, headers=cabeceras), timeout=30) as r:
                texto = r.read().decode()
                return r.status, json.loads(texto) if texto else {}
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace")
        except OSError as e:
            fatal(f"Keycloak no responde: {e}")

    def _pedir(self, metodo, url, datos, tipo):
        for intento in (1, 2):
            if not self.token:
                estado, r = self._http("POST", f"{self.url}/realms/{self.realm}/protocol/openid-connect/token",
                                       urllib.parse.urlencode(self.cred).encode(),
                                       {"Content-Type": "application/x-www-form-urlencoded"})
                if estado != 200:
                    fatal(f"no consigo el token ({estado}): {r}")
                self.token = r["access_token"]
            estado, r = self._http(metodo, url, None if datos is None else json.dumps(datos).encode(),
                                   {"Content-Type": tipo, "Authorization": "Bearer " + self.token})
            if estado == 401 and intento == 1:   # token caducado a mitad de proceso
                self.token = None
                continue
            if estado >= 400:
                raise ErrorKeycloak(f"{estado} en {metodo} {url[len(self.url):]}: {r}")
            return r

    def scim(self, metodo, ruta, datos=None):
        return self._pedir(metodo, f"{self.url}/realms/{self.realm}/scim/v2{ruta}", datos,
                           "application/scim+json")

    def admin(self, metodo, ruta, datos=None):
        return self._pedir(metodo, f"{self.url}/admin/realms/{self.realm}{ruta}", datos, "application/json")

    def parche(self, ruta, **operacion):
        self.scim("PATCH", ruta, {"schemas": [S_PATCH], "Operations": [operacion]})

    def preparar(self):
        self.grupos = {g["name"]: g["id"] for g in self.admin("GET", "/groups?max=1000")}
        faltan = set(DEPARTAMENTOS + (GRUPO_TERCEROS, GRUPO_TECNICAS)) - set(self.grupos)
        if faltan:
            fatal(f"faltan grupos en Keycloak: {', '.join(sorted(faltan))}. Ejecuta configurar.py")

    def _usuario(self, ident):
        q = urllib.parse.urlencode({"username": ident.lower(), "exact": "true"})
        r = self.admin("GET", f"/users?{q}")
        return r[0] if r else None

    def _permisos(self, uid):
        grupos = self.admin("GET", f"/users/{uid}/groups")
        roles = [r for r in self.admin("GET", f"/users/{uid}/role-mappings/realm")
                 if not r["name"].startswith("default-roles-")]
        return grupos, roles

    def usuarios(self):
        inicio = 0
        while True:
            lote = self.admin("GET", f"/users?briefRepresentation=false&first={inicio}&max=200")
            yield from lote
            if len(lote) < 200:
                return
            inicio += 200

    def personas_activas(self):
        if not hasattr(self, "_personas"):
            self._personas = set()
            for u in self.usuarios():
                at = {k: (v or [""])[0] for k, v in u.get("attributes", {}).items()}
                if at.get("tipo_identidad") == "persona" and at.get("situacion") == "activa":
                    self._personas.add(normal(f"{u.get('firstName', '')} {u.get('lastName', '')}"))
        return self._personas

    def reloj(self, fechas):
        """Fecha mas reciente que ya refleja Keycloak, segun el ultimo evento de cada cuenta."""
        hoy = None
        for u in self.usuarios():
            h = (u.get("attributes", {}).get("ultimo_evento") or [""])[0]
            f = fecha(h.split(":", 1)[1]) if h.startswith("CADUCIDAD:") else fechas.get(h)
            if f and (hoy is None or f > hoy):
                hoy = f
        return hoy

    def leer(self, ident):
        """Estado real de la cuenta, con la misma forma que los planificados."""
        u = self._usuario(ident)
        if not u:
            return None
        at = u.get("attributes", {})
        e = {a: (at.get(a) or [""])[0] for a in ATRIBUTOS + ("fecha_ultimo_evento",)}
        grupos, roles = self._permisos(u["id"])
        e.update(nombre=" ".join(x for x in (u.get("firstName"), u.get("lastName")) if x and x != "-"),
                 email=u.get("email", ""), habilitada=u["enabled"],
                 correo_verificado=u.get("emailVerified", False),
                 grupo="+".join(sorted([g["name"] for g in grupos] + ["rol:" + r["name"] for r in roles])))
        return e

    def anotar_fecha(self, ident, f):
        u = self.admin("GET", f"/users/{self._usuario(ident)['id']}")
        u.setdefault("attributes", {})["fecha_ultimo_evento"] = [f]
        self.admin("PUT", f"/users/{u['id']}", u)
        if self.leer(ident)["fecha_ultimo_evento"] != f:
            fatal("Keycloak no guarda el atributo fecha_ultimo_evento: ejecuta antes configurar.py")

    def llevar_a(self, destino, cortar=False):
        """Lleva la cuenta al estado destino. Quita accesos antes de darlos."""
        ident = destino["id_nebula"]
        nombre, _, apellidos = " ".join(destino["nombre"].split()).partition(" ")
        apellidos = apellidos or "-"   # Keycloak exige apellidos
        u = self._usuario(ident)
        nueva = u is None   # recien creada: no puede tener sesiones abiertas
        marcas = {}

        def ahora(clave):
            marcas[clave] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")

        if not u:
            datos = {"schemas": [S_USER], "userName": ident.lower(), "active": False,
                     "name": {"givenName": nombre, "familyName": apellidos}}
            if destino["email"]:
                datos["emails"] = [{"value": destino["email"], "primary": True}]
            try:
                self.scim("POST", "/Users", datos)
            except ErrorKeycloak as e:
                if str(e).startswith("409"):
                    raise ErrorKeycloak(f"otra cuenta de Keycloak ya usa {destino['email']}; "
                                        "¿quedan usuarios del ejemplo antiguo?")
                raise
            u = self._usuario(ident)
        uid = u["id"]
        if u["enabled"] and not destino["habilitada"]:
            self.parche(f"/Users/{uid}", op="replace", path="active", value=False)
            ahora("cuenta_desactivada")
        grupos, roles = self._permisos(uid)
        for g in grupos:
            if g["name"] != destino["grupo"]:
                # Unica forma que funciona en 26.6: con path="members" y value=[...]
                # responde 200 pero no quita a nadie.
                self.parche(f"/Groups/{g['id']}", op="remove", path=f'members[value eq "{uid}"]')
        if roles:
            self.admin("DELETE", f"/users/{uid}/role-mappings/realm", roles)
        if cortar:
            print("\n*** CORTE PROVOCADO a mitad del evento ***", flush=True)
            os._exit(3)
        if destino["grupo"] and destino["grupo"] not in [g["name"] for g in grupos]:
            self.parche(f"/Groups/{self.grupos[destino['grupo']]}", op="add", path="members",
                        value=[{"value": uid}])
        # Cualquier cambio de permisos obliga a volver a entrar con los nuevos.
        self.admin("POST", f"/users/{uid}/logout")
        ahora("sesiones_keycloak_cerradas")
        if self.grafana and not nueva:
            try:
                n = self.grafana.cerrar_sesiones(destino["email"], ident.lower())
                if n is not None:
                    ahora("sesiones_grafana_cerradas")
                    marcas["sesiones_grafana"] = n
            except OSError as e:
                # Sin confirmar el evento: la siguiente ejecucion lo reintentara.
                raise ErrorKeycloak(f"no se pudieron cerrar sus sesiones de Grafana ({e}); "
                                    "comprueba que Grafana esta en marcha y vuelve a ejecutar")
        if destino["habilitada"] and not u["enabled"]:
            self.parche(f"/Users/{uid}", op="replace", path="active", value=True)
        # Los atributos, con la huella del evento, van al final: son la confirmacion.
        u = self.admin("GET", f"/users/{uid}")
        u["attributes"] = dict(u.get("attributes", {}),
                               **{a: [destino[a]] if destino[a] else []
                                  for a in ATRIBUTOS + ("fecha_ultimo_evento",)})
        u.update(firstName=nombre, lastName=apellidos, email=destino["email"],
                 emailVerified=destino["correo_verificado"])
        self.admin("PUT", f"/users/{uid}", u)
        final = self.leer(ident)
        if final["fecha_ultimo_evento"] != destino["fecha_ultimo_evento"]:
            fatal("Keycloak no guarda el atributo fecha_ultimo_evento: ejecuta antes configurar.py")
        if not iguales(final, destino):
            raise ErrorKeycloak("Keycloak acepto el cambio, pero la cuenta no quedo como se esperaba")
        return marcas


def iguales(a, b):
    campos = ATRIBUTOS + ("nombre", "email", "habilitada", "grupo", "correo_verificado")
    limpio = lambda v: " ".join(v.split()) if isinstance(v, str) else v
    return bool(a) and all(limpio(a[c]) == limpio(b[c]) for c in campos)


def ver(e):
    if e is None:
        return "no existe"
    acceso = e["grupo"] or "sin grupo"
    return f"{e['situacion'] or 'sin situacion'}, {acceso}" + ("" if e["habilitada"] else ", sin acceso")


def aplicar(historias, kc, registrar, fallar_en):
    pendientes, previos = [], {}
    for ident, h in historias.items():
        pasos, desde = h["pasos"], 0
        actual = previos[ident] = kc.leer(ident) if kc else None
        if actual and not h["sembrada"]:
            hechos = [n for n, (_, e) in enumerate(pasos, 1) if iguales(actual, e)]
            if hechos:
                desde = hechos[-1]
                f = pasos[desde - 1][1]["fecha_ultimo_evento"]
                if actual["fecha_ultimo_evento"] != f:   # cuenta creada con una version anterior
                    kc.anotar_fecha(ident, f)
            else:
                print(f"[desvio]  {ident}: '{ver(actual)}' no corresponde a su historia; "
                      "se lleva al estado final")
                registrar("desvio", id_nebula=ident, encontrado=ver(actual))
                desde = len(pasos) - 1
        pendientes += [(ev, e) for ev, e in pasos[desde:]]
    pendientes.sort(key=lambda x: (x[0]["fecha"], x[0]["orden"]))

    cuenta, fallidos = {}, {}
    for ev, estado in pendientes:
        ident = ev["id_nebula"]
        if ident in fallidos:
            continue
        marcas = {}
        if kc:
            try:
                marcas = kc.llevar_a(estado, cortar=fallar_en == ev["evento_id"])
            except ErrorKeycloak as e:
                fallidos[ident] = str(e)
                print(f"[FALLO]   {ev['evento_id']} {ident}: {e}")
                registrar("fallo", evento=ev["evento_id"], id_nebula=ident, motivo=str(e))
                continue
        cuenta[ev["tipo_evento"]] = cuenta.get(ev["tipo_evento"], 0) + 1
        print(f"{ev['fecha']} {ev['evento_id']:<9} {ev['tipo_evento']:<15} {ident}  "
              f"{ver(previos.get(ident))}  ->  {ver(estado)}"
              + (f"  [{marcas['sesiones_grafana']} sesion(es) de Grafana cerrada(s)]"
                 if marcas.get("sesiones_grafana") else ""))
        registrar("aplicado", evento=ev["evento_id"], tipo=ev["tipo_evento"], id_nebula=ident,
                  fecha_efecto=str(ev["fecha"]), antes=ver(previos.get(ident)), despues=ver(estado), **marcas)
        previos[ident] = estado
    return cuenta, fallidos


def revisar_responsables(historias):
    """Avisa de terceros y cuentas tecnicas cuyo responsable no es una persona activa."""
    personas = {normal(h["estado"]["nombre"]): h["estado"]["situacion"]
                for h in historias.values() if h["estado"]["tipo_identidad"] == "persona"}
    for ident, h in sorted(historias.items()):
        e = h["estado"]
        campo = {"tercero": "patrocinador", "cuenta_tecnica": "propietario"}.get(e["tipo_identidad"])
        if campo and e["situacion"] == "activa":
            s = personas.get(normal(e[campo]))
            if s is None:
                yield f"{ident}: su {campo}, {e[campo]}, no figura como persona en el CSV"
            elif s != "activa":
                yield f"{ident}: su {campo}, {e[campo]}, esta de baja; hay que reasignarlo"


def secreto():
    if os.environ.get("KC_SCIM_CLIENT_SECRET"):
        return os.environ["KC_SCIM_CLIENT_SECRET"]
    ruta = os.path.join(RAIZ, ".env")
    if os.path.exists(ruta):
        with open(ruta, encoding="utf-8-sig") as fh:
            for linea in fh:
                k, _, v = linea.strip().partition("=")
                if k == "KC_SCIM_CLIENT_SECRET" and v:
                    return v
    fatal("falta KC_SCIM_CLIENT_SECRET (variable de entorno o .env). Ejecuta antes configurar.py")


def main():
    for flujo in (sys.stdout, sys.stderr):   # consolas de Windows sin UTF-8
        flujo.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="Aprovisionamiento desde el CSV de RR. HH.")
    ap.add_argument("--csv", default=os.path.join(RAIZ, "data", "rrhh_nebula_eventos.csv"))
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--fecha", type=fecha, help="fecha de corte AAAA-MM-DD (por defecto, hoy)")
    g.add_argument("--todo", action="store_true", help="procesa tambien los eventos con fecha futura")
    ap.add_argument("--prorrogas", default=PRORROGAS, help="fichero de prorrogas de terceros")
    ap.add_argument("--simular", action="store_true", help="no conecta con Keycloak")
    ap.add_argument("--fallar-en", metavar="EVENTO", help="corta a mitad de ese evento (prueba de CA-07)")
    a = ap.parse_args()

    inicio = time.time()
    registrar = Registro(not a.simular)
    rechazos = []

    def rechazar(ev, motivo):
        rechazos.append((ev, str(motivo)))
        registrar("rechazado", evento=ev["evento_id"], tipo=ev["tipo_evento"],
                  id_nebula=ev["id_nebula"], motivo=str(motivo))

    eventos, filas = leer_csv(a.csv, rechazar)
    prorrogas = leer_prorrogas(a.prorrogas, rechazar)
    # De quien no aparece en este CSV solo cuenta su ultima prorroga: las anteriores
    # ya estan superadas y volver a evaluarlas solo generaria rechazos falsos.
    en_csv = {e["id_nebula"] for e in eventos}
    ultima = {p["id_nebula"]: p["evento_id"] for p in prorrogas}
    prorrogas = [p for p in prorrogas if p["id_nebula"] in en_csv or ultima[p["id_nebula"]] == p["evento_id"]]
    eventos = sorted(eventos + prorrogas, key=lambda e: (e["fecha"], e["orden"]))
    corte = a.fecha or dt.date.today()
    if a.todo and eventos:
        corte = max(corte, eventos[-1]["fecha"])
    kc = None
    if not a.simular:
        kc = Keycloak(os.environ.get("KC_URL", "http://localhost:8080"),
                      os.environ.get("KC_REALM", "nebula"),
                      os.environ.get("KC_SCIM_CLIENT_ID", "conector-scim"), secreto())
        if os.environ.get("GRAFANA_URL", "http://localhost:3000"):
            kc.grafana = Grafana(os.environ.get("GRAFANA_URL", "http://localhost:3000"))
        try:
            reloj = kc.reloj({e["huella"]: e["fecha"] for e in eventos})
        except ErrorKeycloak as e:
            fatal(str(e))
        if reloj and reloj > corte:
            print(f"Keycloak ya refleja el {reloj}: se usa esa fecha de corte para no retroceder.")
            corte = reloj
    futuros = [e for e in eventos if e["fecha"] > corte]
    print(f"CSV: {filas} eventos{f' + {len(prorrogas)} prorrogas' if prorrogas else ''}. Fecha de corte: {corte}. Pendientes por fecha futura: {len(futuros)}"
          + (f" ({', '.join(e['evento_id'] for e in futuros)})" if futuros else "") + "\n")
    registrar("inicio", csv=os.path.basename(a.csv), eventos=filas, corte=str(corte))

    try:
        if kc:
            kc.preparar()
        historias = planificar(eventos, corte, kc, rechazar)
        cuenta, fallidos = aplicar(historias, kc, registrar, a.fallar_en)
        mal = [i for i, h in historias.items() if kc and not iguales(kc.leer(i), h["estado"])]
    except ErrorKeycloak as e:
        registrar("fallo", motivo=str(e))
        fatal(str(e))

    print(f"\n{'Simulados' if a.simular else 'Aplicados'}: {sum(cuenta.values())} {cuenta or ''}")
    print(f"Rechazados: {len(rechazos)}")
    for ev, motivo in rechazos:
        print(f"  - {ev['evento_id'] or 'sin id'} {ev['id_nebula']}: {motivo}")
    avisos = list(revisar_responsables(historias))
    if avisos:
        print(f"Avisos: {len(avisos)}")
        for x in avisos:
            print("  - " + x)
            registrar("aviso", motivo=x)
    if kc:
        print(f"Verificacion: {len(historias) - len(mal)} de {len(historias)} cuentas como indica el CSV"
              + (f". MAL: {', '.join(mal)}" if mal else ""))
    registrar("fin", aplicados=sum(cuenta.values()), rechazados=len(rechazos),
              fallidos=len(fallidos), no_conformes=mal, segundos=round(time.time() - inicio, 2))
    sys.exit(1 if fallidos or mal else 0)


if __name__ == "__main__":
    main()
