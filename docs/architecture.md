# Arquitectura del laboratorio

## Diseño inicial

El laboratorio se plantea como un entorno aislado con uno o más endpoints de prueba que envían telemetría a Wazuh y/o Splunk. Los servicios SIEM deben exponerse solo a la red local del laboratorio y protegerse con credenciales seguras.

```text
[Endpoints de prueba] ──> [Wazuh agent/manager] ──> [Wazuh indexer/dashboard]
          └─────────────> [Splunk Universal Forwarder] ──> [Splunk]
```

## Decisiones pendientes

- Método de despliegue y versiones compatibles.
- Recursos disponibles (CPU, RAM y almacenamiento).
- Sistema operativo de los endpoints de prueba.
- Si se usará una VM única o varias máquinas aisladas.
- Fuentes sintéticas que se utilizarán para validar las detecciones.

## Controles de seguridad

- No conectar servicios del laboratorio a redes de producción.
- No publicar puertos de administración en Internet.
- Usar credenciales únicas y no guardarlas en el repositorio.
- Mantener snapshots o copias para restablecer el laboratorio.
- Usar datos sintéticos o debidamente anonimizados.

## Arquitectura ampliada SIEM + IT GRC + criptografía poscuántica

La arquitectura ampliada complementa el esquema conceptual inicial. Las fuentes autorizadas incluyen configuración de endpoints, inventario de bibliotecas, metadatos de certificados y KMS, terminaciones TLS propias y cuestionarios de proveedores. Nunca se recogen llaves privadas ni secretos. Los recolectores normalizan los eventos a JSON/JSONL con UTC, `asset_id`, `source`, versión de parser, política y referencia protegida a evidencia.

```text
Fuentes autorizadas/sintéticas → normalización → JSONL común
        ├── Wazuh agents → manager (reglas + SCA)
        ├── Splunk forwarder/API → index (SPL; RBA si hay ES)
        └── validador local → score reproducible y pruebas
                         ↓
             hallazgo + riesgo + evidencia + dueño
```

Wazuh Security Configuration Assessment permite verificar endpoints mediante políticas YAML y generar resultados de configuración; úsalo como evidencia de hardening, no como certificación [1]. Splunk Enterprise Security puede agregar hallazgos por entidad mediante riesgo basado en alertas; las consultas del proyecto son SPL de ejemplo y no presuponen que ES/RBA esté instalado [2].

Cada detección conserva `policy_id`, `policy_version`, `asset_id`, `owner_team`, `change_id` y `evidence_ref`. Los hashes locales solo permiten comparar bytes; no demuestran autoría o inmutabilidad sin controles adicionales.

FIPS 203 especifica ML-KEM para establecimiento/encapsulación de claves; FIPS 204 especifica ML-DSA y FIPS 205 SLH-DSA para firmas. Consulta las publicaciones oficiales y sus notas de posibles erratas antes de adoptar implementaciones [3][4][5]. La hoja de ruta comienza con inventario, priorización por sensibilidad y vida útil, dependencias de proveedores y pruebas de interoperabilidad [6].

## Referencias

[1]: https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/index.html "Wazuh Security Configuration Assessment"
[2]: https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.2/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security "Splunk Enterprise Security risk-based alerting"
[3]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 ML-KEM"
[4]: https://csrc.nist.gov/pubs/fips/204/final "NIST FIPS 204 ML-DSA"
[5]: https://csrc.nist.gov/pubs/fips/205/final "NIST FIPS 205 SLH-DSA"
[6]: https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography "CISA NSA NIST quantum readiness migration"
