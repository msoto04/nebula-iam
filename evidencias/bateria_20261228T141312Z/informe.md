# Batería de evidencias del aprovisionamiento

- Ejecución: 2026-12-28T14:13:12+00:00 (UTC)
- CSV: `rrhh_nebula_eventos.csv`
- Realm de pruebas: `nebula-pruebas` (creado desde cero en esta ejecución)
- Resultado: **12 de 12 comprobaciones superadas**

| Criterio | Qué se comprueba | Resultado | Detalle | Evidencia | Hora (UTC) |
|---|---|---|---|---|---|
| CA-07 | error a mitad de ejecucion | PASA | corte en EVT-013 (traslado de N-1004); la reejecucion deja 14 de 14 cuentas conformes | 01_corte_provocado.txt, 02_recuperacion.txt | 14:13:27.437 |
| R-11 | idempotencia | PASA | una tercera ejecucion no aplica ningun cambio | 03_repeticion.txt | 14:13:27.438 |
| CA-01 | altas con propietario o patrocinador | PASA | 14 identidades creadas, todas con responsable | 02_recuperacion.txt | 14:13:27.580 |
| CA-09 | eventos anomalos | PASA | 4 rechazados y registrados (EVT-021 N-1001: alta duplicada: la identidad ya existe; EVT-022 N-1006: departamento inexistente en la matriz de acceso: Calidad; EVT-023 N-1099: baja sin alta previa; EVT-024 N-1009: registro incompleto: falta nombre, email); 14 cuentas, ninguna duplicada | 02_recuperacion.txt, auditoria.jsonl | 14:13:27.618 |
| CA-02 | traslado | PASA | EVT-017 N-1003: de Auditoría a Desarrollo. Ahora grupos ['Desarrollo'], roles ['grafana-editor'] | 02_recuperacion.txt | 14:13:27.683 |
| CA-02 | traslado | PASA | EVT-013 N-1004: de Desarrollo a Sistemas. Ahora grupos ['Sistemas'], roles ['grafana-admin']. Sin el rol grafana-editor de Desarrollo | 02_recuperacion.txt | 14:13:27.727 |
| CA-04 | reincorporacion | PASA | EVT-016 N-1007: de Sistemas a Desarrollo. Ahora grupos ['Desarrollo'], roles ['grafana-editor']. Inicio de sesion: Account is not fully set up. Sin el rol grafana-admin de Sistemas | 02_recuperacion.txt | 14:13:28.067 |
| CA-06 | cuenta tecnica | PASA | C-3001: propietario Marta Vidal, finalidad 'conector de aprovisionamiento', revision 2027-04-01; inicio de sesion: Account disabled |  | 14:13:28.291 |
| CA-06 | cuenta tecnica | PASA | C-3002: propietario Leo Cabañas, finalidad 'integración continua', revision 2027-04-01; inicio de sesion: Account disabled |  | 14:13:28.510 |
| R-03 | prorroga solo por el patrocinador | PASA | N-2002: Leo Cabañas no puede prorrogar (rechazada); Marta Vidal si, caducidad 2026-12-30 -> 2027-01-27 | 04_prorroga_no_patrocinador.txt, 05_prorroga_patrocinador.txt | 14:13:32.270 |
| CA-05 | tercero con la caducidad vencida | PASA | N-2002 caduca el 2027-01-27. Antes: Account is not fully set up. Despues de procesar esa fecha: caducada, inicio de sesion: Account disabled | 06_caducidad.txt | 14:13:34.797 |
| R-02 | inventario de identidades | PASA | ninguna identidad sin responsable y ninguna duplicada | 07_inventario.txt | 14:13:35.891 |

Cada fichero de evidencia contiene la salida completa del comando, con su hora de inicio y fin. `auditoria.jsonl` es el registro de auditoría de esta ejecución.
