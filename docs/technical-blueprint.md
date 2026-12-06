# Plano técnico: SIEM, IT GRC y observabilidad criptográfica poscuántica

## Propósito

Este laboratorio une monitoreo SIEM, gobernanza de riesgo tecnológico (IT GRC) y preparación criptográfica poscuántica. La parte cuántica **no pretende detectar una computadora cuántica en la red**. El objetivo es identificar dónde una organización depende de criptografía de clave pública vulnerable ante un computador cuántico criptográficamente relevante, priorizar esa exposición y registrar evidencia de migración.

NIST publicó FIPS 203 (ML-KEM para establecimiento/encapsulación de claves), FIPS 204 (ML-DSA para firmas) y FIPS 205 (SLH-DSA para firmas) el 13 de agosto de 2024. Antes de seleccionar implementaciones, revisa las erratas y notas de cada publicación; NIST mantiene notas de posibles actualizaciones en varias páginas FIPS [1] [2] [3]. CISA, NSA y NIST recomiendan crear una hoja de ruta, inventariar criptografía y considerar dependencias de proveedores para preparar la transición [4].

## Arquitectura propuesta

```text
 Activos autorizados / fuentes sintéticas
   ├─ Inventario criptográfico (TLS, certificados, KMS, bibliotecas, endpoints)
   ├─ Wazuh agents: eventos, FIM y Security Configuration Assessment
   └─ Splunk forwarder/API: registros normalizados, búsquedas y paneles
                 │
                 ▼
      Esquema común JSONL (sin secretos ni material de claves)
                 │
        ┌────────┴─────────┐
        ▼                  ▼
   Wazuh manager      Splunk / ES opcional
   reglas + SCA        SPL + RBA opcional
        └────────┬─────────┘
                 ▼
  Casos de detección, evidencias, riesgos GRC y métricas
```

Mantén el SIEM en una red de laboratorio, con datos sintéticos. Wazuh SCA evalúa políticas YAML de configuración y reporta incumplimientos; sirve como fuente de evidencia de hardening, pero no reemplaza una auditoría formal [5]. Splunk Enterprise Security puede correlacionar hallazgos intermedios en riesgo por entidad y generar findings; RBA es una capacidad de ES, no debe suponerse presente en todo Splunk [6].

## Modelo de amenazas y alcance

El proyecto cubre exposición criptográfica observable: algoritmos y usos declarados, tamaño/clase de clave, protocolo negociado, fechas de certificados, inventario incompleto, desviación de política, fallos de rotación, resultados de validación de firma y dependencias de proveedores. La telemetría puede provenir de endpoints propios, inventarios de bibliotecas, KMS, PKI y terminaciones TLS autorizadas.

No se recopilan claves privadas, secretos compartidos, contenido descifrado ni datos personales. No se infiere que un algoritmo es inseguro solo por su nombre: la clasificación debe considerar uso, parámetros, biblioteca, contexto y política aprobada. RSA/ECC son prioridad de migración poscuántica para usos de clave pública; AES y SHA requieren análisis diferente y no se deben etiquetar automáticamente como comprometidos. Una anomalía es una señal para investigar, no prueba de intrusión.

## Esquema común de eventos

Los ejemplos en `../sample-logs/crypto-events.jsonl` usan claves planas para facilitar la ingestión y las reglas. Cada evento debe incluir:

- `timestamp`: UTC ISO-8601; sincroniza los relojes de las fuentes.
- `event_type`: `crypto_inventory`, `crypto_policy_violation`, `certificate_status`, `crypto_handshake` o `inventory_gap`.
- `asset_id`, `owner_team`, `environment`, `source`: identificador seudónimo y contexto operativo.
- `algorithm`, `algorithm_family`, `crypto_use`, `protocol`, `protocol_version`, `key_bits`: observables no secretos.
- `pqc_status`: `pqc`, `legacy`, `hybrid`, `unknown` o `not_applicable`; no declarar `pqc` sin validar implementación y negociación.
- `approved`: booleano según política versionada, no juicio universal de seguridad.
- `sensitivity`, `data_lifetime_years`, `asset_criticality`, `inventory_confidence`, `vendor_dependency`, `anomaly`: valores numéricos entre 0 y 1 para el modelo de priorización.
- `policy_id`, `policy_version`, `evidence_ref`, `change_id`: trazabilidad GRC; `evidence_ref` apunta a un expediente protegido, no contiene secretos.

Normaliza primero tiempo, nombres y unidades; conserva la fuente original y la versión del parser para que una regla sea reproducible. El hash de un registro no prueba quién lo originó. Para evidencia fuerte, aplica control de acceso, transporte autenticado, retención inmutable y firma/atestación gestionada por una PKI o servicio de claves.

## Priorización matemática, explicable y revisable

Para cada activo `i`, asigna valores normalizados `A,S,L,C,U,V,O ∈ [0,1]`:

- `A`: exposición criptográfica poscuántica según uso/política (`1` alto, `0` no aplicable o política validada).
- `S`: sensibilidad del dato protegido.
- `L`: fracción normalizada de vida útil/confidencialidad requerida del dato.
- `C`: criticidad del activo.
- `U = 1 - inventory_confidence`: incertidumbre del inventario.
- `V`: dependencia/riesgo de proveedor que limita la migración.
- `O`: anomalía operacional observada.

La puntuación inicial es:

```text
R_i = round(100 × (0.25A + 0.20S + 0.18L + 0.14C + 0.10U + 0.08V + 0.05O))
```

Se limita a `[0,100]`. Es un **índice de priorización del laboratorio**, no una probabilidad de compromiso, puntuación CVSS ni requisito normativo. Los pesos son hipótesis editables; el responsable GRC debe documentar dueño, justificación, fecha, tolerancia y aprobación. La interacción `A×L×S` destaca datos capturados hoy que deben seguir confidenciales durante años; se puede mantener como una métrica separada `HNDL = A×S×L` en vez de ocultarla en el total.

Bandas iniciales para pruebas, no umbrales universales: `0–24` observar; `25–49` completar evidencia; `50–74` plan de tratamiento; `75–100` revisión prioritaria. Ajusta con ejercicios de laboratorio y métricas de falsos positivos. No uses el score para bloquear producción automáticamente.

### Detección de cambios de comportamiento

Para una serie por activo y ventana temporal `x_t` (por ejemplo, número de cambios de algoritmo o fallos de validación), estima mediana `m` y desviación absoluta mediana `MAD = median(|x_t - m|)`. El puntaje robusto es:

```text
z_robusto = 0.6745 × (x_t - m) / MAD
```

Trata `MAD=0` como caso especial (sin división; usa umbral absoluto mínimo o agrega ventana). `|z_robusto| > 3.5` es un candidato de anomalía inicial, no una regla de producción; exige suficientes observaciones, separación por clase de activo y revisión estacional. Para detectar una deriva pequeña pero persistente, CUSUM unilateral:

```text
S_t = max(0, S_(t-1) + x_t - μ_0 - k)
alarma si S_t > h
```

`μ_0` se estima en ventana base limpia; `k` y `h` se calibran con datos históricos y tolerancia de falsas alarmas. Reinicia o segmenta la serie tras cambios aprobados (`change_id`) para no alertar por mantenimiento previsto.

La entropía de Shannon `H(X) = -Σ p_j log₂(p_j)` puede describir distribución de algoritmos o protocolos. Úsala para detectar cambios de mezcla, nunca como prueba de que una clave es fuerte, está comprometida o es cuántica; el tamaño de muestra, la mezcla de servicios y la cardinalidad afectan el resultado.

## Casos de detección del laboratorio

1. **Uso no aprobado:** `approved=false`, sin `change_id` aprobado. Enriquecer con dueño, política y activo.
2. **Inventario PQC prioritario:** algoritmo de clave pública legacy y combinación alta de sensibilidad, vida útil y exposición. Generar tarea de migración, no bloqueo automático.
3. **Caída de cobertura:** baja `inventory_confidence`, fuente ausente o antigüedad superior al SLA de inventario.
4. **Deriva de criptografía:** el mismo `asset_id` negocia algoritmos/protocolos distintos fuera de ventana de cambio.
5. **Certificado/clave por vencer o rotación fallida:** alerta a propietario y flujo de renovación.
6. **Integridad de evidencia:** hash/firmas de manifiestos no coinciden o un lote llegó con huecos. Evitar afirmar que hash local equivale a firma.
7. **Concentración de riesgo:** múltiples señales bajas del mismo activo/identidad se agregan; RBA puede ser útil si está disponible [6].
8. **Hallazgo GRC vencido:** control con evidencia caducada, excepción expirada o acción correctiva sin dueño.

## Comandos de laboratorio

Ejecuta únicamente en el repositorio y en infraestructura propia/aislada. No pegues tokens en la línea de comandos ni captures claves privadas.

Validar JSONL y campos obligatorios:

```bash
jq -e 'select((.timestamp|type)=="string" and (.asset_id|type)=="string" and (.event_type|type)=="string" and (.algorithm|type)=="string")' sample-logs/crypto-events.jsonl >/dev/null
```

Calcular el hash SHA-256 de los archivos de muestra para control de cambios (esto no firma autoría):

```bash
sha256sum sample-logs/crypto-events.jsonl
```

Ejecutar el analizador determinista incluido:

```bash
python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl
```

Inspeccionar un endpoint TLS **propio o de laboratorio autorizado**. Este comando consulta solamente la negociación TLS; no prueba todas las capacidades criptográficas del servicio:

```bash
openssl s_client -connect lab.example.test:443 -servername lab.example.test -brief </dev/null
```

Analizar un certificado que ya se obtuvo de forma autorizada:

```bash
openssl x509 -in server-cert.pem -noout -subject -issuer -dates -serial -pubkey
```

Para Wazuh, prueba reglas locales primero con `wazuh-logtest` en un host de laboratorio y el JSON sintético; valida la sintaxis de reglas de acuerdo con la versión desplegada antes de reiniciar el manager. Instala el archivo `detections/wazuh-local.xml` solo en un entorno de prueba. No se incluyen credenciales ni llamadas autenticadas.

## Criterios de éxito

- ≥95% de eventos válidos en datos sintéticos se parsean; campos obligatorios faltantes se contabilizan.
- Cada hallazgo incluye fuente, política/version, activo, explicación del score y evidencia enlazada.
- Cada caso tiene al menos una prueba positiva, una negativa y un falso positivo documentado.
- Un cambio autorizado no dispara una alerta de deriva sin contexto de cambio.
- Riesgos con evidencia caducada no aparecen como “cumplidos”.
- El responsable puede reproducir el score y explicar los pesos.

## Referencias

[1]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 ML-KEM"
[2]: https://csrc.nist.gov/pubs/fips/204/final "NIST FIPS 204 ML-DSA"
[3]: https://csrc.nist.gov/pubs/fips/205/final "NIST FIPS 205 SLH-DSA"
[4]: https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography "CISA NSA NIST quantum readiness migration"
[5]: https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/index.html "Wazuh Security Configuration Assessment"
[6]: https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.2/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security "Splunk Enterprise Security risk-based alerting"
[7]: https://www.nist.gov/cyberframework "NIST Cybersecurity Framework 2.0"
