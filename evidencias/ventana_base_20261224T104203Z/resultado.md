# Ventana residual tras una baja (línea base)

- Medición: 2026-12-24T10:42:03.434+00:00 (UTC)
- Modo: **base** — la baja cierra solo las sesiones de Keycloak
- Vigencia del token de acceso en Keycloak: 300 s; inactividad maxima de sesion: 1800 s
- Consulta a Grafana cada 0.2 s; espera máxima 900 s

**Ventana residual: mínima 596.09 s, máxima 596.09 s, media 596.09 s (1 de 1 repeticiones).**

| Rep. | Persona | Rol | Sesión abierta | Inicio de la baja | Fin de la baja | Cierre en Grafana (registro) | Última respuesta | Primer rechazo | Ventana (s) | Inicio de sesión nuevo |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | N-9104203 | Editor | 10:42:06.956 | 10:42:10.010 | 10:42:10.912 | - | 10:52:05.825 | 10:52:06.097 | 596.09 | denegado (cuenta desactivada) |

La ventana va desde que empieza a procesarse la baja hasta la primera consulta que Grafana rechaza; su precisión es el intervalo entre consultas. Sin cierre en Grafana, la sesión solo cae cuando Grafana comprueba de nuevo el token de Keycloak y no puede renovarlo.

Horas en UTC. Cada repetición tiene al lado su registro de consultas (`rN_sondeos.csv`), la salida del aprovisionamiento y el registro de auditoría con la hora exacta de cada cierre de sesión.
