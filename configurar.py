#!/usr/bin/env python3
"""Configura el Keycloak local del ejemplo de Nebula y lanza el aprovisionamiento.

Se puede ejecutar varias veces: crea lo que falta y corrige lo que esta mal.
No borra nada y no muestra los secretos en pantalla.

Uso (desde la carpeta del docker-compose.yml):
    python configurar.py            # eventos vigentes a dia de hoy
    python configurar.py --todo     # los argumentos se pasan a aprovisionar.py
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

KC = "http://localhost:8080"
REALM = os.environ.get("KC_REALM", "nebula")
ADMIN = os.environ.get("KC_ADMIN_USER", "admin")
CLAVE = os.environ.get("KC_ADMIN_PASSWORD", "nebula-admin-2026")
AQUI = os.path.dirname(os.path.abspath(__file__))
TOKEN = None

# Grupo -> rol en Grafana. Sin rol, Grafana asigna Viewer (solo lectura).
GRUPOS = {"Sistemas": "grafana-admin", "Desarrollo": "grafana-editor",
          "Auditoría": None, "Terceros": None, "Cuentas técnicas": None}
# Atributos de gobierno: los mismos que ATRIBUTOS en aprovisionar.py.
ATRIBUTOS = ("id_nebula", "tipo_identidad", "situacion", "departamento", "patrocinador",
             "propietario", "finalidad", "fecha_revision", "caducidad", "ultimo_evento",
             "fecha_ultimo_evento")


def pedir(metodo, ruta, datos=None, form=False, admite404=False):
    cab = {}
    cuerpo = None
    if datos is not None:
        cuerpo = (urllib.parse.urlencode(datos) if form else json.dumps(datos)).encode()
        cab["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    if TOKEN:
        cab["Authorization"] = "Bearer " + TOKEN
    try:
        with urllib.request.urlopen(
            urllib.request.Request(KC + ruta, data=cuerpo, method=metodo, headers=cab)
        ) as r:
            texto = r.read().decode()
            return json.loads(texto) if texto else {}
    except urllib.error.HTTPError as e:
        if e.code == 404 and admite404:
            return None
        sys.exit(f"ERROR {e.code} en {metodo} {ruta}\n{e.read().decode(errors='replace')}")
    except (urllib.error.URLError, ConnectionError) as e:
        sys.exit(f"ERROR: Keycloak no responde en {KC} ({e}). Comprueba: docker compose ps")


def entrar():
    global TOKEN
    TOKEN = pedir("POST", "/realms/master/protocol/openid-connect/token", {
        "grant_type": "password", "client_id": "admin-cli",
        "username": ADMIN, "password": CLAVE,
    }, form=True)["access_token"]


def asegurar_cliente(client_id, ajustes):
    """Crea el cliente o corrige sus ajustes. Devuelve (id interno, secreto)."""
    base = f"/admin/realms/{REALM}/clients"
    hallados = pedir("GET", f"{base}?clientId={client_id}")
    if not hallados:
        pedir("POST", base, {"clientId": client_id, "protocol": "openid-connect", "enabled": True})
        hallados = pedir("GET", f"{base}?clientId={client_id}")
        print(f"[creado]    cliente {client_id}")
    rep = hallados[0]
    cambios = []
    for clave, valor in ajustes.items():
        if clave == "attributes":
            rep.setdefault("attributes", {})
            for k, v in valor.items():
                if rep["attributes"].get(k, "") != v:   # Keycloak guarda "" como ausente
                    rep["attributes"][k] = v
                    cambios.append(k)
        elif clave == "redirectUris":
            faltan = [u for u in valor if u not in rep.get("redirectUris", [])]
            if faltan:
                rep["redirectUris"] = rep.get("redirectUris", []) + faltan
                cambios.append(clave)
        elif rep.get(clave) != valor:
            rep[clave] = valor
            cambios.append(clave)
    if cambios:
        pedir("PUT", f"{base}/{rep['id']}", rep)
        print(f"[corregido] {client_id}: {', '.join(cambios)}")
    else:
        print(f"[ok]        cliente {client_id}")
    ruta = f"{base}/{rep['id']}/client-secret"
    secreto = (pedir("GET", ruta, admite404=True) or {}).get("value")
    if not secreto:
        secreto = pedir("POST", ruta)["value"]
    return rep["id"], secreto


def asegurar_mapper(cid, nombre, tipo, config):
    base = f"/admin/realms/{REALM}/clients/{cid}/protocol-mappers/models"
    for m in pedir("GET", base):
        if m["protocolMapper"] == tipo:
            if all(m["config"].get(k) == v for k, v in config.items()):
                print(f"[ok]        mapper {nombre}")
                return
            m["config"].update(config)
            pedir("PUT", f"{base}/{m['id']}", m)
            print(f"[corregido] mapper {nombre}")
            return
    pedir("POST", base, {"name": nombre, "protocol": "openid-connect",
                         "protocolMapper": tipo, "config": config})
    print(f"[creado]    mapper {nombre}")


def asegurar_atributos():
    """Declara los atributos en el perfil de usuario. Solo los ve y edita un
    administrador: nadie puede prorrogarse a si mismo la caducidad."""
    ruta = f"/admin/realms/{REALM}/users/profile"
    perfil = pedir("GET", ruta)
    hay = {a["name"] for a in perfil["attributes"]}
    faltan = [a for a in ATRIBUTOS if a not in hay]
    if not faltan:
        print("[ok]        atributos de gobierno")
        return
    perfil["attributes"] += [{"name": a, "displayName": a, "multivalued": False,
                              "permissions": {"view": ["admin"], "edit": ["admin"]}} for a in faltan]
    pedir("PUT", ruta, perfil)
    print(f"[creado]    atributos de gobierno: {', '.join(faltan)}")


def asegurar_grupos():
    """Crea los grupos y hace que el rol de cada uno sea el de la matriz."""
    base = f"/admin/realms/{REALM}/groups"
    hay = {g["name"]: g["id"] for g in pedir("GET", f"{base}?max=1000")}
    for nombre, rol in GRUPOS.items():
        if nombre not in hay:
            pedir("POST", base, {"name": nombre})
            hay = {g["name"]: g["id"] for g in pedir("GET", f"{base}?max=1000")}
            print(f"[creado]    grupo {nombre}")
        ruta = f"{base}/{hay[nombre]}/role-mappings/realm"
        actuales = pedir("GET", ruta)
        sobran = [x for x in actuales if x["name"] != rol]
        if sobran:
            pedir("DELETE", ruta, sobran)
            print(f"[corregido] grupo {nombre}: roles sobrantes retirados")
        if rol and rol not in [x["name"] for x in actuales]:
            pedir("POST", ruta, [pedir("GET", f"/admin/realms/{REALM}/roles/{rol}")])
            print(f"[corregido] grupo {nombre}: rol {rol}")
    print("[ok]        grupos y matriz de acceso")


def asegurar_totp_usuarios_existentes():
    """R-05: exige CONFIGURE_TOTP a los usuarios humanos ya existentes que no
    tengan OTP configurado. Salta cuentas tecnicas (service-account-* y admin)."""
    base = f"/admin/realms/{REALM}/users"
    usuarios = pedir("GET", f"{base}?max=1000")
    actualizados = 0
    for u in usuarios:
        username = u.get("username", "")
        if username.startswith("service-account-") or username == ADMIN:
            continue
        uid = u["id"]
        creds = pedir("GET", f"{base}/{uid}/credentials")
        tiene_otp = any(c.get("type") == "otp" for c in creds)
        acciones = list(u.get("requiredActions") or [])
        if not tiene_otp and "CONFIGURE_TOTP" not in acciones:
            acciones.append("CONFIGURE_TOTP")
            pedir("PUT", f"{base}/{uid}", {"requiredActions": acciones})
            actualizados += 1
    if actualizados:
        print(f"[corregido] CONFIGURE_TOTP añadido a {actualizados} usuario(s) existente(s)")
    else:
        print("[ok]        todos los usuarios existentes ya tienen OTP o CONFIGURE_TOTP")


def asegurar_politicas_realm():
    """Configura R-05 (NIST SP 800-63B + TOTP), R-06 (fuerza bruta),
    sesiones y auditoria de eventos de forma idempotente."""
    deseado = {
        # R-05: NIST SP 800-63B (min 15 chars, sin caducidad forzada ni reglas raras)
        "passwordPolicy": "length(15) and notUsername(undefined)",

        # R-05: Politica TOTP estandar (6 digitos, 30 s)
        "otpPolicyType": "totp",
        "otpPolicyAlgorithm": "HmacSHA1",
        "otpPolicyDigits": 6,
        "otpPolicyPeriod": 30,
        "otpPolicyLookAheadWindow": 1,

        # R-06: Proteccion contra fuerza bruta (bloqueo temporal tras 5 intentos)
        "bruteForceProtected": True,
        "permanentLockout": False,
        "failureFactor": 5,
        "maxFailureWaitSeconds": 900,
        "minimumQuickLoginWaitSeconds": 60,
        "waitIncrementSeconds": 60,
        "maxDeltaTimeSeconds": 43200,
        "quickLoginCheckMilliSeconds": 1000,

        # Sesiones: vigencias justificadas para Nebula
        "ssoSessionIdleTimeout": 1800,       # 30 min de inactividad
        "ssoSessionMaxLifespan": 28800,      # 8 h (jornada laboral)
        "accessTokenLifespan": 300,          # 5 min (acota ventana residual)
        "revokeRefreshToken": True,          # rotacion estricta (RFC 9700)
        "refreshTokenMaxReuse": 0,

        # Auditoria (R-06 y R-12)
        "eventsEnabled": True,
        "eventsExpiration": 2592000,         # 30 dias
        "adminEventsEnabled": True,
        "adminEventsDetailsEnabled": True,
        # Tipos de evento: inicios y cierres de sesion, bloqueos, cambios de
        # credenciales y, para reconstruir un robo de sesion (R-12, CA-08), el
        # canje del codigo y cada renovacion de token, con la IP de origen.
        "enabledEventTypes": sorted([
            "LOGIN", "LOGIN_ERROR", "LOGOUT", "LOGOUT_ERROR",
            "CODE_TO_TOKEN", "CODE_TO_TOKEN_ERROR",
            "REFRESH_TOKEN", "REFRESH_TOKEN_ERROR",
            "USER_INFO_REQUEST", "USER_INFO_REQUEST_ERROR",
            "UPDATE_PASSWORD", "UPDATE_TOTP", "REMOVE_TOTP",
            "USER_DISABLED_BY_TEMPORARY_LOCKOUT",
            "USER_DISABLED_BY_PERMANENT_LOCKOUT",
        ]),
    }

    actual = pedir("GET", f"/admin/realms/{REALM}")
    def igual(a, b):   # Keycloak puede devolver las listas en otro orden
        return sorted(a) == sorted(b) if isinstance(b, list) and isinstance(a, list) else a == b
    cambios = [k for k, v in deseado.items() if not igual(actual.get(k), v)]
    if cambios:
        pedir("PUT", f"/admin/realms/{REALM}", deseado)
        print(f"[corregido] politicas del realm: {', '.join(cambios)}")
    else:
        print("[ok]        politicas del realm (NIST, fuerza bruta, sesiones, eventos)")

    # R-05: TOTP obligatorio por defecto para usuarios nuevos
    ruta_ra = f"/admin/realms/{REALM}/authentication/required-actions/CONFIGURE_TOTP"
    accion = pedir("GET", ruta_ra)
    if not (accion.get("enabled") and accion.get("defaultAction")):
        accion["enabled"] = True
        accion["defaultAction"] = True
        pedir("PUT", ruta_ra, accion)
        print("[corregido] required action CONFIGURE_TOTP obligatoria por defecto")
    else:
        print("[ok]        required action CONFIGURE_TOTP obligatoria por defecto")

    # R-05: TOTP obligatorio tambien para usuarios existentes sin OTP
    asegurar_totp_usuarios_existentes()


def guardar_env(variable, secreto):
    ruta = os.path.join(AQUI, ".env")
    lineas = []
    if os.path.exists(ruta):
        with open(ruta, encoding="utf-8-sig") as fh:
            lineas = fh.read().splitlines()
    nueva = f"{variable}={secreto}"
    if nueva in lineas:
        print(f"[ok]        .env: {variable}")
        return
    lineas = [x for x in lineas if not x.strip().startswith(variable + "=")]
    with open(ruta, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join([nueva] + lineas) + "\n")
    print(f"[corregido] .env: {variable}")


def preparar_realm():
    """Deja el realm REALM configurado. Devuelve (secreto SCIM, secreto Grafana).
    La bateria de evidencias lo usa para montar un realm de pruebas identico: toda
    configuracion nueva del realm (MFA, contrasenas, sesiones...) debe ir aqui."""
    entrar()

    realm = pedir("GET", f"/admin/realms/{REALM}", admite404=True)
    if realm is None:
        pedir("POST", "/admin/realms", {"realm": REALM, "enabled": True, "scimApiEnabled": True})
        entrar()  # el token anterior no incluye permisos sobre el realm nuevo
        print(f"[creado]    realm {REALM} con SCIM")
    elif not realm.get("scimApiEnabled"):
        pedir("PUT", f"/admin/realms/{REALM}", {"scimApiEnabled": True})
        print("[corregido] SCIM API activada en el realm")
    else:
        print(f"[ok]        realm {REALM} con SCIM")

    asegurar_politicas_realm()

    # Cliente del conector
    cid, secreto_scim = asegurar_cliente("conector-scim", {
        "enabled": True, "publicClient": False, "bearerOnly": False,
        "clientAuthenticatorType": "client-secret", "serviceAccountsEnabled": True,
    })
    asegurar_mapper(cid, "audiencia-scim", "oidc-audience-mapper", {
        "included.custom.audience": f"{KC}/realms/{REALM}/scim/v2",
        "access.token.claim": "true",
    })
    cuenta = pedir("GET", f"/admin/realms/{REALM}/clients/{cid}/service-account-user")["id"]
    rm = pedir("GET", f"/admin/realms/{REALM}/clients?clientId=realm-management")[0]["id"]
    roles = [pedir("GET", f"/admin/realms/{REALM}/clients/{rm}/roles/{r}")
             for r in ("manage-users", "query-users", "query-groups")]
    pedir("POST", f"/admin/realms/{REALM}/users/{cuenta}/role-mappings/clients/{rm}", roles)
    print("[ok]        roles de la cuenta de servicio")

    # Cliente de Grafana
    gid, secreto_grafana = asegurar_cliente("grafana", {
        "enabled": True, "publicClient": False, "bearerOnly": False,
        "clientAuthenticatorType": "client-secret", "standardFlowEnabled": True,
        "redirectUris": ["http://localhost:3000/login/generic_oauth"],
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "post.logout.redirect.uris": "http://localhost:3000/login",
            # Grafana no implementa el cierre de sesion OIDC por back-channel:
            # Keycloak no puede avisarle. Ese sentido lo cubren la revocacion de
            # sesiones de Grafana que hace aprovisionar.py y las vigencias de
            # sesion de Grafana del docker-compose.yml (ver README, R-07).
            "backchannel.logout.url": "",
        },
    })
    asegurar_mapper(gid, "roles-de-realm", "oidc-usermodel-realm-role-mapper", {
        "claim.name": "roles", "multivalued": "true", "jsonType.label": "String",
        "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true",
    })
    for rol in ("grafana-admin", "grafana-editor"):
        if pedir("GET", f"/admin/realms/{REALM}/roles/{rol}", admite404=True) is None:
            pedir("POST", f"/admin/realms/{REALM}/roles", {"name": rol})
            print(f"[creado]    rol {rol}")
    asegurar_atributos()
    asegurar_grupos()
    return secreto_scim, secreto_grafana


def main():
    conector = os.path.join(AQUI, "scripts", "aprovisionar.py")
    if not os.path.exists(conector):
        sys.exit("ERROR: falta scripts/aprovisionar.py junto a docker-compose.yml")
    secreto_scim, secreto_grafana = preparar_realm()
    guardar_env("GRAFANA_CLIENT_SECRET", secreto_grafana)
    guardar_env("KC_SCIM_CLIENT_SECRET", secreto_scim)

    print("\n--- Aprovisionando desde el CSV ---", flush=True)
    entorno = dict(os.environ, KC_URL=KC, KC_REALM=REALM,
                   KC_SCIM_CLIENT_ID="conector-scim", KC_SCIM_CLIENT_SECRET=secreto_scim)
    r = subprocess.run([sys.executable, conector] + sys.argv[1:], env=entorno)
    if r.returncode:
        sys.exit(r.returncode)
    print("\nAhora ejecuta:  docker compose up -d")


if __name__ == "__main__":
    main()