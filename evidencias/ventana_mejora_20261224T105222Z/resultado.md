# Ventana residual tras una baja (con la mejora)

- Medición: 2026-12-24T10:52:22.148+00:00 (UTC)
- Modo: **mejora** — la baja cierra las sesiones de Keycloak y de Grafana
- Vigencia del token de acceso en Keycloak: 300 s; inactividad maxima de sesion: 1800 s
- Consulta a Grafana cada 0.2 s; espera máxima 900 s

**Ventana residual: mínima 0.92 s, máxima 1.23 s, media 1.03 s (3 de 3 repeticiones).**

| Rep. | Persona | Rol | Sesión abierta | Inicio de la baja | Fin de la baja | Cierre en Grafana (registro) | Última respuesta | Primer rechazo | Ventana (s) | Inicio de sesión nuevo |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | N-9105222 | Editor | 10:52:25.155 | 10:52:28.206 | 10:52:29.345 | 10:52:29.205 | 10:52:29.148 | 10:52:29.432 | 1.23 | denegado (cuenta desactivada) |
| 2 | N-9105230 | Editor | 10:52:32.366 | 10:52:35.393 | 10:52:36.397 | 10:52:36.205 | 10:52:36.082 | 10:52:36.335 | 0.94 | denegado (cuenta desactivada) |
| 3 | N-9105237 | Editor | 10:52:39.146 | 10:52:42.196 | 10:52:43.226 | 10:52:43.036 | 10:52:42.849 | 10:52:43.119 | 0.92 | denegado (cuenta desactivada) |

La ventana va desde que empieza a procesarse la baja hasta la primera consulta que Grafana rechaza; su precisión es el intervalo entre consultas. Sin cierre en Grafana, la sesión solo cae cuando Grafana comprueba de nuevo el token de Keycloak y no puede renovarlo.

Horas en UTC. Cada repetición tiene al lado su registro de consultas (`rN_sondeos.csv`), la salida del aprovisionamiento y el registro de auditoría con la hora exacta de cada cierre de sesión.
