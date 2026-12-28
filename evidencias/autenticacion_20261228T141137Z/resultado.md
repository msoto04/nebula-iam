# Autenticación: contraseñas, MFA y fuerza bruta (R-05 y R-06)

- Prueba: 2026-12-28T14:11:37+00:00 (UTC), contra http://localhost:3000 y Keycloak http://localhost:8080
- Inicios de sesión reales en Grafana a través de Keycloak con dos personas de prueba, que se borran al terminar.
- Resultado: **todas las comprobaciones superadas**

| Requisito | Comprobación | Resultado | Detalle | Hora (UTC) |
|---|---|---|---|---|
| R-05 | contraseña de 14 caracteres | OK | rechazada: Invalid password: minimum length 15. | 14:11:42.484 |
| R-05 | frase de 30 caracteres, solo minúsculas y espacios | OK | aceptada: no se exigen mayúsculas, números ni símbolos | 14:11:42.892 |
| R-05 | sin caducidad forzada ni reglas de composición | OK | política del realm: length(15) and notUsername(undefined) | 14:11:42.892 |
| R-05 | primer acceso | OK | Keycloak obliga a configurar el código TOTP antes de entrar | 14:11:45.016 |
| R-05 | contraseña correcta, sin código | OK | Keycloak pide el código y no da acceso | 14:11:45.782 |
| R-05 | código erróneo | OK | acceso denegado | 14:11:45.859 |
| R-05 | contraseña y código correctos | OK | entra en Grafana | 14:12:01.528 |
| R-06 | 5 intentos fallidos | OK | cuenta bloqueada temporalmente (5 fallos registrados) | 14:12:13.001 |
| R-06 | contraseña correcta durante el bloqueo | OK | acceso denegado | 14:12:13.040 |
| R-06 | tipo de bloqueo | OK | temporal: 60 s la primera vez, hasta 900 s | 14:12:13.040 |
| R-06 | evento de bloqueo en Keycloak | OK | USER_DISABLED_BY_TEMPORARY_LOCKOUT a las 14:12:11.322 | 14:12:13.329 |

## Eventos de Keycloak de N-9141137

| Hora (UTC) | Evento | Error | IP |
|---|---|---|---|
| 14:11:44.150 | UPDATE_TOTP | - | 172.18.0.1 |
| 14:11:44.210 | LOGIN | - | 172.18.0.1 |
| 14:11:44.294 | CODE_TO_TOKEN | - | 172.18.0.3 |
| 14:11:44.361 | USER_INFO_REQUEST | - | 172.18.0.3 |
| 14:11:45.320 | LOGOUT | - | 172.18.0.1 |
| 14:11:45.799 | LOGIN_ERROR | invalid_user_credentials | 172.18.0.1 |
| 14:12:00.920 | LOGIN | - | 172.18.0.1 |
| 14:12:00.984 | CODE_TO_TOKEN | - | 172.18.0.3 |
| 14:12:00.993 | USER_INFO_REQUEST | - | 172.18.0.3 |
| 14:12:01.822 | LOGOUT | - | 172.18.0.1 |

## Eventos de Keycloak de N-9141201

| Hora (UTC) | Evento | Error | IP |
|---|---|---|---|
| 14:12:04.592 | LOGIN_ERROR | invalid_user_credentials | 172.18.0.1 |
| 14:12:06.283 | LOGIN_ERROR | invalid_user_credentials | 172.18.0.1 |
| 14:12:07.979 | LOGIN_ERROR | invalid_user_credentials | 172.18.0.1 |
| 14:12:09.611 | LOGIN_ERROR | invalid_user_credentials | 172.18.0.1 |
| 14:12:11.293 | LOGIN_ERROR | invalid_user_credentials | 172.18.0.1 |
| 14:12:11.322 | USER_DISABLED_BY_TEMPORARY_LOCKOUT | - | 172.18.0.1 |
| 14:12:13.009 | LOGIN_ERROR | user_temporarily_disabled | 172.18.0.1 |
