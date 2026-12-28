# Matriz de acceso verificada en Grafana

- Prueba: 2026-12-28T14:13:58+00:00 (UTC), contra http://localhost:3000
- Cada persona inicia sesión de verdad a través de Keycloak (OIDC con PKCE) e intenta las tres operaciones con su propia sesión.
- Lectura: abrir un panel existente. Escritura: crear un panel. Administración: crear un equipo de usuarios. Entre paréntesis, el código HTTP que devolvió Grafana.
- Resultado: **la matriz se cumple en todos los perfiles**

| Perfil | Persona | Nombre | Rol en Grafana | Lectura | Escritura | Administración | Hora (UTC) |
|---|---|---|---|---|---|---|---|
| Sistemas | N-1001 | Marta Vidal | Admin | SÍ (200) ✓ | SÍ (200) ✓ | SÍ (200) ✓ | 14:14:01.071 |
| Desarrollo | N-1002 | Leo Cabañas | Editor | SÍ (200) ✓ | SÍ (200) ✓ | no (403) ✓ | 14:14:03.479 |
| Auditoría | N-1009 | Álvaro Mendieta | Viewer | SÍ (200) ✓ | no (403) ✓ | no (403) ✓ | 14:14:05.527 |
| Tercero | N-2002 | Wei Chen | Viewer | SÍ (200) ✓ | no (403) ✓ | no (403) ✓ | 14:14:07.422 |

Matriz esperada: Sistemas administra, Desarrollo escribe, Auditoría y terceros solo leen. Lo creado durante la prueba se borra al terminar y se cierran las sesiones de las personas probadas.
