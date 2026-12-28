# Nébula: gobierno de identidades desde los eventos de RR. HH.

Trabajo integrador IAM, Arquitecturas de Seguridad (REF M2-2026-27).

Esta solución convierte el fichero de eventos de RR. HH. en accesos efectivos y verificables. Keycloak 26.6 actúa como proveedor de identidad, Grafana como aplicación federada por OIDC con PKCE, y un conjunto de scripts en Python aprovisiona por SCIM, aplica las reglas de negocio y genera las evidencias.

## Índice

1. [Requisitos](#1-requisitos)
2. [Puesta en marcha desde cero](#2-puesta-en-marcha-desde-cero)
3. [Uso diario](#3-uso-diario)
4. [Evidencias de los criterios de aceptación](#4-evidencias-de-los-criterios-de-aceptación)
5. [Reto funcional con un CSV desconocido](#5-reto-funcional-con-un-csv-desconocido)
6. [Cómo funciona](#6-cómo-funciona)
7. [Errores habituales](#7-errores-habituales)
8. [Volver a empezar y limpieza](#8-volver-a-empezar-y-limpieza)

## 1. Requisitos

- Docker Desktop (o Docker Engine con Compose).
- Python 3.9 o superior. Solo se usa la biblioteca estándar: no hay nada que instalar con `pip`.
- Puertos libres en el equipo: 8080 (Keycloak) y 3000 (Grafana).

Estructura del proyecto:

```
nebula/
├── docker-compose.yml          Keycloak 26.6 con SCIM, Grafana y el sincronizador de sesiones
├── configurar.py               configura Keycloak y lanza el aprovisionamiento
├── env.example.txt             plantilla del .env (sin secretos)
├── data/
│   ├── rrhh_nebula_eventos.csv eventos de RR. HH. (fuente autorizada)
│   └── prorrogas.csv           prórrogas de terceros (se crea al conceder la primera)
├── scripts/
│   ├── aprovisionar.py         procesa el CSV y aplica las reglas de negocio (R-01, R-03, R-04, R-09, R-10, R-11)
│   ├── prorrogar.py            prórroga de un tercero por su patrocinador (R-03)
│   ├── comprobar.py            ¿puede esta persona entrar? ¿con qué nivel? (reto, R-02)
│   ├── bateria.py              demuestra CA-01, 02, 04, 05, 06, 07 y 09 con informe
│   ├── medir_ventana.py        mide la ventana residual tras una baja (R-09, CA-03)
│   ├── probar_matriz.py        verifica la matriz de acceso en Grafana (R-08)
│   ├── probar_autenticacion.py contraseñas, MFA y fuerza bruta (R-05, R-06)
│   ├── probar_cierre.py        cierre de sesión en los dos sentidos (R-07)
│   └── sincronizar_sesiones.py cierra en Grafana las sesiones cerradas en Keycloak (R-07)
├── registros/auditoria.jsonl   registro de auditoría del aprovisionamiento (se crea al ejecutar)
├── registros/sesiones.jsonl    cierres de sesión hechos por el sincronizador
└── evidencias/                 informes con marcas de tiempo (se crea al ejecutar)
```

## 2. Puesta en marcha desde cero

Todos los comandos se ejecutan desde la carpeta del proyecto, la que contiene `docker-compose.yml`. En Windows, en PowerShell, las rutas llevan `\` en lugar de `/`.

**Paso 1. Arrancar Keycloak y Grafana.**

```
docker compose up -d
```

Keycloak tarda unos 30 segundos en responder la primera vez. Se puede comprobar abriendo http://localhost:8080.

**Paso 2. Configurar Keycloak y cargar el CSV.**

```
python configurar.py --todo
```

Este comando crea el realm `nebula` con SCIM activado, los clientes `conector-scim` y `grafana`, los roles, los grupos de la matriz de acceso y los atributos de gobierno. Después guarda los secretos de los clientes en `.env` y procesa el CSV completo. Se puede ejecutar tantas veces como se quiera: crea lo que falta, corrige lo que está mal y no borra nada.

La salida debe terminar con:

```
Aplicados: 22 ...
Rechazados: 4
Verificacion: 14 de 14 cuentas como indica el CSV
```

Los 4 rechazados son los eventos anómalos que el CSV incluye a propósito (EVT-021 a EVT-024).

**Paso 3. Reiniciar Grafana con su secreto.**

```
docker compose up -d
```

En el paso 1 Grafana arrancó sin el secreto del cliente OIDC, que no existía todavía. Este comando lo recrea leyendo el `.env` que acaba de generarse. Solo hace falta la primera vez.

**Paso 4. Comprobar.**

```
python scripts/comprobar.py --todos
```

Debe mostrar 14 identidades, `Duplicadas: ninguna` y `Sin propietario ni patrocinador: ninguna`.

Accesos de laboratorio (datos ficticios; cambiadlos antes de cualquier uso real):

| Consola | Dirección | Usuario | Contraseña |
|---|---|---|---|
| Keycloak (administración) | http://localhost:8080 (realm `nebula`) | `admin` | `nebula-admin-2026` |
| Grafana (administrador local) | http://localhost:3000 | `admin` | `nebula-grafana-2026` |

Las personas del CSV entran en Grafana con el botón **Sign in with Keycloak (Nébula)**. SCIM no establece contraseñas: para probar con una persona, asignadle una en Keycloak (Users → la persona → Credentials → Set password, con *Temporary* desactivado).

## 3. Uso diario

### Procesar el CSV

```
python scripts/aprovisionar.py                  # eventos con fecha de efecto hasta hoy
python scripts/aprovisionar.py --todo           # el CSV completo, también fechas futuras
python scripts/aprovisionar.py --simular --todo # valida el CSV sin tocar Keycloak
python scripts/aprovisionar.py --csv otro.csv   # cualquier CSV con el mismo formato
```

Códigos de salida: `0` todo procesado (los rechazos son errores gestionados), `1` fallo técnico en alguna cuenta, `2` no se pudo ejecutar.

Para que el aprovisionamiento sea automático (R-01) y las caducidades de terceros se apliquen el día que vencen (R-03), hay que programarlo a diario:

- Windows: `schtasks /Create /TN "Nebula aprovisionamiento" /SC DAILY /ST 06:00 /TR "python C:\ruta\al\proyecto\scripts\aprovisionar.py"`
- Linux o macOS (`crontab -e`): `0 6 * * * cd /ruta/al/proyecto && python3 scripts/aprovisionar.py`

### Prorrogar el acceso de un tercero (R-03)

```
python scripts/prorrogar.py N-2002 --patrocinador "Marta Vidal" --dias 90
```

Solo se acepta si la pide el patrocinador actual, que debe ser una persona activa de Nébula, si el tercero no está de baja y si no supera 90 días desde la concesión. Si se acepta, se anota en `data/prorrogas.csv`, se aplica en Keycloak y queda en el registro de auditoría.

### Consultar una identidad

```
python scripts/comprobar.py "Sara Prats"     # por id de Nébula, usuario, correo o nombre
python scripts/comprobar.py --todos --guardar
```

Indica si la persona puede iniciar sesión, con qué rol entraría en Grafana, qué puede hacer (lectura, escritura, administración), su responsable y su caducidad. También compara Keycloak con Grafana y avisa si alguien conserva una sesión abierta o un rol antiguo. Solo consulta: no cambia nada.

## 4. Evidencias de los criterios de aceptación

Todos los scripts de evidencias guardan sus resultados en `evidencias/`, con marcas de tiempo UTC.

| Comando | Qué demuestra | Duración |
|---|---|---|
| `python scripts/bateria.py` | CA-01, CA-02, CA-04, CA-05, CA-06, CA-07, CA-09, R-02, R-03 y R-11 | unos segundos |
| `python scripts/probar_matriz.py` | R-08: la matriz de acceso, con inicio de sesión real de cada perfil en Grafana | unos segundos |
| `python scripts/probar_autenticacion.py` | R-05 y R-06: política de contraseñas, acceso con y sin segundo factor, bloqueo tras 5 intentos y su evento | unos 40 segundos |
| `python scripts/probar_cierre.py` | R-07: cierre de sesión de Grafana hacia Keycloak y de Keycloak hacia Grafana, cronometrado | unos segundos |
| `python scripts/medir_ventana.py --modo base` | R-09 y CA-03: ventana residual sin cerrar la sesión de Grafana (línea base). Antes, `docker compose stop sincronizador`; después, `docker compose start sincronizador` | hasta 15 minutos |
| `python scripts/medir_ventana.py --modo mejora --repeticiones 3` | R-09 y CA-03: ventana residual con la contramedida | unos segundos |

- **`bateria.py`** trabaja en un realm aparte, `nebula-pruebas`, que borra y vuelve a crear en cada ejecución. El realm `nebula` no se modifica. Acepta `--csv` para ejecutarse con cualquier CSV.
- **`probar_matriz.py`** asigna a las cuatro personas probadas una contraseña aleatoria que no se guarda y, como el realm exige MFA, les configura un segundo factor nuevo (el que tuvieran se borra). También crea en Grafana el panel «Nébula: panel de prueba».
- **`probar_autenticacion.py`** y **`probar_cierre.py`** usan personas de prueba nuevas, que se borran al terminar.
- **`medir_ventana.py`** crea una persona de prueba, la da de baja con el aprovisionamiento normal y la borra al terminar.

Resultados obtenidos el 24 de diciembre de 2026:

| Prueba | Resultado |
|---|---|
| Batería | 12 de 12 comprobaciones superadas |
| Matriz de acceso | Los 4 perfiles coinciden con la matriz |
| Ventana residual, línea base | 596 s |
| Ventana residual, con la contramedida | 1,03 s de media (0,92 a 1,23 s, 3 repeticiones) |

[Parte de C: añadid aquí los comandos y resultados de R-12 y CA-08.]

## 5. Reto funcional con un CSV desconocido

Con los servicios en marcha y el CSV de desarrollo ya cargado:

1. Guardar el CSV del reto en la carpeta del proyecto, por ejemplo como `reto.csv`.
2. Validarlo sin tocar nada: `python scripts/aprovisionar.py --csv reto.csv --simular --todo`
3. Procesarlo: `python scripts/aprovisionar.py --csv reto.csv --todo`
4. Repetirlo para demostrar la idempotencia: debe mostrar `Aplicados: 0`.
5. Responder a las preguntas del profesor con `python scripts/comprobar.py <persona>`.
6. Opcional: `python scripts/bateria.py --csv reto.csv` demuestra los criterios sobre ese CSV en el realm de pruebas.

No hace falta tocar el código ni corregir nada a mano.

## 6. Cómo funciona

### Procesamiento del CSV

1. **Lectura:** se valida el formato y se ordenan los eventos por fecha de efecto. A igual fecha se respeta el orden del fichero.
2. **Planificación:** se recorre la historia de cada identidad y se calcula el estado que debe dejar cada evento. Un evento anómalo se rechaza con su motivo y no detiene a los demás.
3. **Aplicación:** se compara cada cuenta de Keycloak con su historia y se ejecuta solo lo que falta. Cada cuenta guarda la huella y la fecha del último evento aplicado, que se escriben al final de cada evento. Por eso una ejecución interrumpida se completa al reejecutar (CA-07) y una repetición no cambia nada (R-11).

### Reglas de negocio

| Regla | Implementación |
|---|---|
| Matriz de acceso | Grupo de Keycloak por departamento, con su rol: Sistemas → `grafana-admin`, Desarrollo → `grafana-editor`, Auditoría y Terceros sin rol (Viewer). Grafana traduce los roles con `GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH`. |
| Traslado | Se quitan los grupos y roles anteriores antes de dar los nuevos. |
| Baja | Cuenta desactivada, sin grupos, y sesiones cerradas en Keycloak y en Grafana. |
| Reincorporación | La misma cuenta, reactivada solo con el grupo del departamento actual. |
| Terceros | Patrocinador obligatorio, siempre solo lectura, caducidad a 90 días desde el alta, prórroga solo por el patrocinador. |
| Cuentas técnicas | Propietario, finalidad y fecha de revisión obligatorios. Cuenta deshabilitada: no admite inicio de sesión interactivo. |
| Anómalos | Alta duplicada, departamento inexistente, evento sin alta previa, registro incompleto, fecha no válida o correo ya usado: se rechazan y se registran. |
| Permisos manuales | Un grupo o rol añadido a mano se retira en la siguiente ejecución. |

### Comportamientos a tener en cuenta

- **El tiempo no retrocede.** Si Keycloak ya refleja una fecha posterior a la pedida (por ejemplo, tras probar una caducidad con `--fecha`), se usa esa fecha.
- **Varios ficheros.** Si una cuenta fue modificada desde otro CSV con una fecha posterior, los eventos más antiguos no la cambian. Así, volver a procesar el CSV de desarrollo nunca deshace una baja procesada con el del reto.
- **Grafana debe estar en marcha.** Si no responde al procesar una baja o un traslado de una cuenta existente, el evento queda pendiente y se reintenta en la siguiente ejecución.
- **Cierre de sesión coordinado (R-07).** De Grafana hacia Keycloak funciona: al salir de Grafana se cierra también la sesión de Keycloak (RP-Initiated Logout). De Keycloak hacia Grafana, Grafana no puede enterarse por sí mismo, porque no implementa el cierre de sesión OIDC por back-channel. Lo resuelve el servicio `sincronizador` del `docker-compose.yml`: cada 3 segundos revisa quién tiene sesión en Grafana y, si esa persona ya no tiene sesión en Keycloak o su cuenta está desactivada, le cierra la de Grafana y lo anota en `registros/sesiones.jsonl`. Además, el aprovisionamiento revoca las sesiones de Grafana en cada baja y traslado, y Grafana limita sus sesiones a 30 minutos de inactividad y 8 horas.
- **Registro de auditoría.** `registros/auditoria.jsonl` guarda una línea JSON por hecho: eventos aplicados con la hora de cada cierre de sesión, rechazos con su motivo, prórrogas y fallos.

## 7. Errores habituales

| Síntoma | Causa | Solución |
|---|---|---|
| `Keycloak no responde` | Keycloak aún está arrancando | Esperar 30 segundos; comprobar con `docker compose ps` |
| `falta KC_SCIM_CLIENT_SECRET` | No existe `.env` | Ejecutar `python configurar.py` |
| Error de redirect al entrar en Grafana | Grafana arrancó sin el secreto | `docker compose up -d` después de `configurar.py` |
| Todos entran como Viewer en Grafana | El claim `roles` no llega al token | `python configurar.py` vuelve a crear el mapper |
| `no se pudieron cerrar sus sesiones de Grafana` | Grafana está parado | `docker compose up -d` y volver a ejecutar |
| La línea base de `medir_ventana.py` sale de pocos segundos | El sincronizador también cierra la sesión | `docker compose stop sincronizador`, medir y `docker compose start sincronizador` |
| Ver qué hace el sincronizador | — | `docker compose logs -f sincronizador` |
| `otra cuenta de Keycloak ya usa ...` | Quedan usuarios de una versión anterior del ejemplo | Empezar de cero (sección 8) |
| `Keycloak no guarda el atributo fecha_ultimo_evento` | El realm se creó con una versión anterior | `python configurar.py` |
| 401 usando 127.0.0.1 | La audiencia SCIM depende del host | Usar siempre `localhost` |

El rol `manage-groups` que mencionaba el ejemplo original no existe en Keycloak 26.6: basta con `manage-users`, `query-users` y `query-groups`, que `configurar.py` asigna.

## 8. Volver a empezar y limpieza

Para empezar de cero:

```
docker compose down
```

Después borrad las carpetas `datos-keycloak`, `datos-grafana` y `registros`, el fichero `.env` y, si existe, `data/prorrogas.csv`. A continuación seguid la sección 2.

Para entregar o compartir el proyecto, no incluyáis `.env`, `datos-keycloak`, `datos-grafana` ni `registros`: contienen secretos y datos de la instalación local. `configurar.py` regenera el `.env` en cada equipo.

Tras la corrección, borrad contenedores y volúmenes con `docker compose down -v` y eliminad las carpetas de datos.
