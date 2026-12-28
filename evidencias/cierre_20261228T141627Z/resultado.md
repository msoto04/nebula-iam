# Cierre de sesión coordinado (R-07)

- Prueba: 2026-12-28T14:16:27+00:00 (UTC), Keycloak http://localhost:8080, Grafana http://localhost:3000
- Cada repetición usa una persona de prueba nueva que inicia sesión de verdad a través de Keycloak.
- **Grafana → Keycloak:** la persona pulsa «Sign out» en Grafana (RP-Initiated Logout).
- **Keycloak → Grafana:** la persona cierra su sesión en Keycloak; Grafana no implementa el cierre por back-channel y lo aplica el servicio «sincronizador».
- Resultado: **el cierre se propaga en los dos sentidos**

| Sentido | Rep. | Persona | Inicio | Fin | Segundos | Resultado | Detalle |
|---|---|---|---|---|---|---|---|
| Grafana → Keycloak | 1 | N-9141627 | 14:16:30.698 | 14:16:31.038 | 0.34 | OK | Grafana redirige a Keycloak; sesiones en Keycloak 1 → 0; Grafana rechaza la sesión; volver a entrar pide la contraseña |
| Keycloak → Grafana | 1 | N-9141631 | 14:16:36.255 | 14:16:39.967 | 3.71 | OK | sesiones en Keycloak tras el cierre: 0 (cerradas a las 14:16:36.441); Grafana deja de aceptar la sesión a los 3.71 s |

Horas en UTC. Las personas de prueba se borran al terminar; su alta y su registro de auditoría quedan en esta carpeta.
