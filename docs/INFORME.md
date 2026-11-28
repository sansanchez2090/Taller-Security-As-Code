# Informe individual — Laboratorio Security as Code

## 1. Datos de entrega
- Nombre: **[PENDIENTE: tu nombre completo]**
- Repositorio: repositorio **propio** en GitHub, en lugar de un fork (ver 1.3): https://github.com/sansanchez2090/Taller-Security-As-Code
- Rama de trabajo: `feature/security-lab` (creada desde `main` en `7a65963`)
- Pull Request: #1 `feature/security-lab` → `main`: https://github.com/sansanchez2090/Taller-Security-As-Code/pull/1
- Fecha de ejecución del laboratorio: 2026-11-28

### 1.1 Entorno local

| Componente | Versión | Observación |
|---|---|---|
| Sistema operativo | Windows 10 Home 22H2 (10.0.19045) | PowerShell 5.1 y Git Bash |
| Git | 2.42.0.windows.2 | |
| Python local | 3.10.6 | El README pide ≥ 3.11. La app solo usa la biblioteca estándar y se probó en 3.10.6 (local) y en 3.11.18 (contenedor). |
| Docker | Cliente y servidor 28.3.2 (Docker Desktop) | El daemon estaba detenido al inicio; se arrancó Docker Desktop antes de construir la imagen. |
| Gitleaks | 8.30.1 | No estaba instalado; se instaló con `winget install Gitleaks.Gitleaks`. |
| Checkov | 3.4.11 | No estaba instalado; se instaló con `pip` en un entorno virtual **fuera** del repositorio, para que `gitleaks dir .` no analice `site-packages`. |
| Trivy | 0.76.2 | No estaba instalado; se instaló con `winget install AquaSecurity.Trivy`. Base de datos descargada el 2026-11-28 14:18 (`evidence/logs/00-trivy-db-preparacion.txt`). |
| Terraform | No instalado | No hace falta: Checkov analiza el HCL de forma estática. No se ejecutó `terraform validate` ni `terraform apply`. |

### 1.2 Estado inicial y trazabilidad Git

Estado al empezar, en `main` y antes de crear la rama:

```text
$ git status
On branch main
Your branch is up to date with 'origin/main'.
Untracked files:
        INFORME.md          <- plantilla local sin versionar; se eliminó después y no forma parte de la entrega

$ git log --oneline -5
7a65963 Update INFORME.md
8268734 Update README.md
74b291a chore: initial Security as Code lab
```

Se creó la rama con `git switch -c feature/security-lab`. El trabajo se dividió en commits pequeños, uno por actividad, para que cada hallazgo se pueda seguir hasta su corrección y su evidencia:

| Commit | Propósito |
|---|---|
| `ee6e3cf` | `lab: document initial security findings`: evidencias ANTES y `.gitleaks.toml` |
| `fa2ab41` | `fix(secrets)`: el token se lee del entorno (Actividad 1) |
| `eb1f308` | `fix(iac)`: bucket S3 privado y cifrado (Actividad 2) |
| `902a7bc` | `fix(deps)`: `urllib3` 2.8.0 e imagen endurecida (Actividad 3) |
| `07cbbd2` | `lab: add post-remediation evidence`: evidencias DESPUÉS |
| `bf7e17c` | `ci`: acciones fijadas por SHA, token de mínimo privilegio y puerta de Trivy (Actividad 4) |
| `b2e5f63` y siguientes | Este informe |

Ningún commit introduce credenciales. El valor con formato de token sigue en el commit heredado `74b291a`; la sección 3.1 explica por qué y qué se haría en un caso real.

**Sobre las evidencias.** Cada PNG de `evidence/` se generó a partir de la salida real de consola, guardada también como texto en `evidence/logs/*.txt`. Cada log empieza con la fecha, la rama y el commit. Solo se enmascararon dos tipos de dato, siempre de forma visible: (a) valores con formato `ghp_…`, como `ghp_[REDACTADO]`, porque el log de traza de Gitleaks no respeta `--redact`; (b) los campos `Author`/`Email` del commit original, como `[REDACTADO: dato personal]`.

### 1.3 Repositorio propio en lugar de fork

El README indica hacer un *fork*. En su lugar se usó un **repositorio propio en GitHub**, creado vacío, con el mismo historial que el original:

1. Se comprobó que el remoto `origin` estaba vacío (`git ls-remote origin` sin referencias) y que `main` local apuntaba al commit base original `7a65963`.
2. `git push -u origin main` publicó `main` exactamente en ese commit, sin ningún cambio del laboratorio. Es la línea base contra la que se compara el PR.
3. `git push -u origin feature/security-lab` publicó la rama del laboratorio.
4. Se abrió el Pull Request `feature/security-lab` → `main` dentro del mismo repositorio.

Consecuencias:
- El flujo de revisión y la ejecución del workflow son los mismos que en un fork: el PR es interno y el workflow corre con el `GITHUB_TOKEN` del propio repositorio.
- No hay relación de fork con el repositorio del curso. Por eso no aplica la restricción de GitHub que deja el token en solo lectura para PRs desde forks.
- El historial heredado (incluido el commit `74b291a` con el token ficticio) se publica tal cual, sin reescribirlo (ver 5.1).

## 2. Análisis inicial

| Herramienta | Archivo/recurso | Hallazgo / regla / CVE | Severidad | Riesgo | Evidencia |
|---|---|---|---|---|---|
| Gitleaks | `src/config.py`, línea 5 (y commit `74b291a`) | `github-pat-any-entropy` (regla añadida en `.gitleaks.toml`). Las reglas por defecto `github-pat` y `generic-api-key` **detectan el patrón pero lo descartan** por baja entropía (0.67 < 3.0). | Alta (evaluación propia; Gitleaks no asigna severidad) | Token con formato de GitHub PAT escrito en el código y en el historial: cualquiera con acceso de lectura al repositorio, a un clon o a la imagen podría usarlo. | `evidence/01-gitleaks-antes.png` |
| Checkov | `infra/main.tf`: `aws_s3_bucket.lab_data` (l. 13-15), `aws_s3_bucket_acl.lab_data_acl` (l. 17-20), `aws_s3_bucket_public_access_block.lab_data` (l. 22-28) | 12 fallos. Acceso público: `CKV_AWS_20`, `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`, `CKV_AWS_56`, `CKV2_AWS_6`. Cifrado KMS: `CKV_AWS_145`. Protección de datos: `CKV_AWS_21`, `CKV2_AWS_61`, `CKV_AWS_144`. Auditoría: `CKV_AWS_18`, `CKV2_AWS_62`. | Crítica para el acceso público; media/baja para el resto (evaluación propia; Checkov OSS no muestra severidad sin API key) | Bucket legible por cualquiera en Internet (`public-read`) y sin ningún bloqueo de acceso público: fuga masiva de datos. | `evidence/02-checkov-antes.png` |
| Trivy | Imagen `security-as-code-lab:local` (Python 3.11 sobre Debian 13.8) | **Python: 9 HIGH.** `urllib3` 1.25.3: CVE-2020-7212, CVE-2023-43804, CVE-2025-66418, CVE-2025-66471, CVE-2026-21441, CVE-2026-44431, CVE-2026-97689 (todas corregidas en 2.8.0). `jaraco.context` 5.3.0: CVE-2026-23949. `wheel` 0.45.1: CVE-2026-24049. **Debian: 54 HIGH**, 0 CRITICAL (1 con parche, 7 `fix_deferred`, 46 `affected`). | HIGH (Trivy) | Denegación de servicio (bombas de descompresión, consumo de memoria/CPU) y fuga de cabeceras sensibles (`Cookie` y otras) en redirecciones entre orígenes. | `evidence/03-trivy-antes.png` |

### 2.1 Gitleaks: detalle

- **Comandos:** `gitleaks dir . -v --redact` y `gitleaks git . -v --redact` (v8.30.1). Se añadió `-v` porque sin él esta versión solo imprime el resumen, sin archivo, línea ni regla. `--redact` evita reproducir el valor en las evidencias. `--no-banner` solo quita el logotipo ASCII.
- **Resultado con la configuración por defecto:** `no leaks found` en los dos modos. **Es un falso negativo.** El log de traza (`--log-level trace`) muestra `skipping finding: low entropy entropy=0.6689956 … rule-id=github-pat`: la regla encuentra el patrón `ghp_` + 36 caracteres, pero lo descarta porque el valor (todo ceros) tiene una entropía de Shannon de 0.67 y la regla exige ≥ 3.0.
- **Medida adoptada:** se creó `.gitleaks.toml`, que **extiende** la configuración por defecto (`useDefault = true`, sin desactivar ninguna regla) y añade `github-pat-any-entropy`, igual que `github-pat` pero sin umbral de entropía. Con ella, sobre el mismo estado sin corregir:
  - `gitleaks dir .` → `src/config.py`, línea 5, regla `github-pat-any-entropy`, `leaks found: 1`.
  - `gitleaks git .` → mismo hallazgo en el commit `74b291acea4169810f5dbe7d96dd4c8b6e7c3b50` (fingerprint `74b291a…:src/config.py:github-pat-any-entropy:5`).
- **Por qué un secreto en el código o en el historial es un riesgo:**
  1. Lo ve cualquiera con acceso de lectura: colaboradores, forks, CI, mirrors, copias de seguridad. Además, viaja dentro de los artefactos construidos (imágenes, paquetes).
  2. Git es inmutable por diseño. Borrar la línea en un commit nuevo no la elimina de los anteriores: `git log -p`, `git show 74b291a:src/config.py` o cualquier clon existente siguen mostrándola. En GitHub persiste además en forks, PRs y cachés.
  3. Los bots que rastrean repositorios públicos buscan precisamente estos prefijos (`ghp_`, `AKIA`…) y prueban las credenciales en minutos.
  4. Un secreto en el código no se puede rotar sin desplegar de nuevo y no deja trazabilidad de quién lo usó. Un gestor de secretos permite rotarlo, revocarlo y auditar su uso.

### 2.2 Checkov: detalle

Resultado: `Passed checks: 5, Failed checks: 12, Skipped checks: 0`.

| Grupo | Política | Recurso | Impacto |
|---|---|---|---|
| Acceso público | `CKV_AWS_20` (ACL con lectura pública) | `aws_s3_bucket.lab_data` (efecto del `aws_s3_bucket_acl` con `public-read`) | Cualquiera puede listar y descargar los objetos. |
| Acceso público | `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`, `CKV_AWS_56` | `aws_s3_bucket_public_access_block.lab_data` | Los cuatro controles estaban en `false`: nada impide ACL ni políticas públicas, ni ahora ni en el futuro. |
| Acceso público | `CKV2_AWS_6` | `aws_s3_bucket.lab_data` | El bucket no tiene un bloqueo de acceso público efectivo. |
| Cifrado | `CKV_AWS_145` | `aws_s3_bucket.lab_data` | Sin clave KMS propia: no hay separación de funciones ni auditoría del uso de la clave. |
| Protección de datos | `CKV_AWS_21` (versionado), `CKV2_AWS_61` (ciclo de vida), `CKV_AWS_144` (replicación) | `aws_s3_bucket.lab_data` | Un borrado o sobrescritura (accidental o por ransomware) no se puede recuperar. |
| Auditoría | `CKV_AWS_18` (logs de acceso), `CKV2_AWS_62` (notificaciones) | `aws_s3_bucket.lab_data` | Una exfiltración no dejaría rastro. |

Dos detalles que conviene notar: `CKV_AWS_19` (cifrado en reposo) **pasaba** aunque el código no declaraba ningún cifrado, porque AWS aplica SSE-S3 por defecto desde 2023. Y `CKV_AWS_375` (ACL de lectura global) también pasaba con `acl = "public-read"`, porque esa política evalúa `access_control_policy` y no las ACL predefinidas. Un "PASSED" no siempre significa lo que su título sugiere.

### 2.3 Trivy: detalle

`trivy image --scanners vuln --severity HIGH,CRITICAL security-as-code-lab:local` (se añadió `--no-progress` para que la evidencia sea legible).

| Paquete | CVE | Severidad | Instalada | Corregida en |
|---|---|---|---|---|
| urllib3 | CVE-2020-7212 | HIGH | 1.25.3 | 1.25.8 |
| urllib3 | CVE-2023-43804 | HIGH | 1.25.3 | 2.0.6 / 1.26.17 |
| urllib3 | CVE-2025-66418 | HIGH | 1.25.3 | 2.6.0 |
| urllib3 | CVE-2025-66471 | HIGH | 1.25.3 | 2.6.0 |
| urllib3 | CVE-2026-21441 | HIGH | 1.25.3 | 2.6.3 |
| urllib3 | CVE-2026-44431 | HIGH | 1.25.3 | 2.7.0 |
| urllib3 | CVE-2026-97689 | HIGH | 1.25.3 | **2.8.0** |
| jaraco.context (vendorizado en `setuptools/_vendor`) | CVE-2026-23949 | HIGH | 5.3.0 | 6.1.0 |
| wheel (vendorizado en `setuptools/_vendor`) | CVE-2026-24049 | HIGH | 0.45.1 | 0.46.2 |
| libzstd1 (Debian) | CVE-2026-124851 | HIGH | 1.5.7+dfsg-1 | 1.5.7+dfsg-1+deb13u1 |
| 21 paquetes Debian más | 13 CVE (ver 3.3) | HIGH | — | Sin parche publicado |

## 3. Correcciones realizadas

### 3.1 Gitleaks: secreto en el código
- **Causa:** el token se escribió como literal en `src/config.py` y `src/app.py` lo usaba como valor por defecto. Además, la configuración por defecto de Gitleaks no lo detectaba (falso negativo por entropía).
- **Cambio realizado:**
  - `src/config.py`: `APP_API_TOKEN = os.getenv("APP_API_TOKEN")`, sin valor por defecto.
  - `src/app.py`: usa una única fuente (`config.APP_API_TOKEN`). Si falta la variable, escribe el error en `stderr` y termina con código 1, en lugar de arrancar con un valor de relleno. Nunca imprime el token.
  - `.gitignore` ya contenía `.env` y `.env.*` (con la excepción `!.env.example`). Se verificó con `git check-ignore -v .env` → `.gitignore:1:.env`. `git log --all -- .env` está vacío: **nunca se versionó un `.env`**. Tampoco existe en local.
  - `.dockerignore` (nuevo) excluye `.env`, `.git` y otros, para que no lleguen al contexto de build.
  - `.gitleaks.toml` (nuevo) mantiene la regla endurecida para impedir que el problema vuelva a introducirse, también en CI.
- **Prueba local** (valor de ejemplo, no es una credencial):
  - `python src/app.py` sin variable → `APP_API_TOKEN no está configurado.` (exit 1).
  - `$env:APP_API_TOKEN = "valor-local-no-versionado"; python src/app.py` → `Aplicación de demostración iniciada. / Token configurado: sí` (exit 0).
  - Mismo resultado dentro del contenedor (`docker run -e APP_API_TOKEN=…`).
- **Por qué reduce el riesgo:** el código ya no contiene secretos, así que el repositorio, sus forks y la imagen se pueden compartir sin exponer credenciales. El secreto se inyecta en tiempo de ejecución desde un sistema que permite rotarlo y auditarlo.
- **Resultado del nuevo análisis** (`evidence/04-gitleaks-despues.png`):
  - `gitleaks dir .` → `no leaks found`.
  - `gitleaks git . --log-opts=main..HEAD` (los commits nuevos de la rama, que es lo que analiza CI en el PR) → `no leaks found`.
  - `gitleaks git .` (historial completo) → **sigue apareciendo 1 hallazgo en `74b291a`.** Es el resultado esperado y se deja visible a propósito; no se creó ningún `.gitleaksignore`.
- **Por qué borrar el secreto del HEAD no limpia el historial:** un commit es una instantánea inmutable identificada por el hash de su contenido. El commit `fa2ab41` solo registra que la línea se eliminó; el objeto de `74b291a` sigue en `.git/objects`, en el remoto y en todos los clones y forks. Eliminarlo exige reescribir el historial (`git filter-repo` o BFG), cambiar el hash de todos los commits posteriores, forzar el push, coordinar a todos los colaboradores y pedir a GitHub que purgue cachés y referencias de PR. Aun así, no se puede garantizar que nadie lo copió. Por eso, en un incidente real, **el primer paso es revocar y rotar la credencial**; la limpieza del historial es secundaria. En este laboratorio el valor es ficticio, así que no se reescribió el historial (ver la decisión 5.1).

### 3.2 Checkov: bucket S3 público
- **Causa:** `aws_s3_bucket_acl` con `acl = "public-read"` y un `aws_s3_bucket_public_access_block` con sus cuatro controles en `false`.
- **Cambio realizado** (`infra/main.tf`, sin `terraform apply`):
  - Se eliminó `aws_s3_bucket_acl` y se añadió `aws_s3_bucket_ownership_controls` con `BucketOwnerEnforced`, que **deshabilita las ACL** por completo (`CKV2_AWS_65` PASSED).
  - `aws_s3_bucket_public_access_block`: `block_public_acls`, `block_public_policy`, `ignore_public_acls` y `restrict_public_buckets` en `true`.
  - **Cifrado conservado y explícito:** `aws_s3_bucket_server_side_encryption_configuration` con `aws:kms` y `bucket_key_enabled`, usando una `aws_kms_key` con rotación automática, ventana de borrado de 30 días y política de clave definida (sin principal `*`).
  - Mejoras adicionales: `aws_s3_bucket_versioning` (`Enabled`); `aws_s3_bucket_lifecycle_configuration` (aborta cargas multiparte incompletas a los 7 días y expira versiones no actuales a los 90); y `aws_s3_bucket_policy`, que deniega cualquier acceso sin TLS (`aws:SecureTransport = false`).
  - **Excepciones acotadas** (comentario `#checkov:skip` dentro del recurso `aws_s3_bucket.lab_data`, solo para esa política y ese recurso, con su motivo):
    - `CKV_AWS_18` (logs de acceso): exige un bucket de logs dedicado, que a su vez dispararía las mismas políticas. En un entorno real se enviarían a una cuenta *log-archive* centralizada. Riesgo residual aceptado: sin trazabilidad de accesos a nivel de objeto.
    - `CKV_AWS_144` (replicación entre regiones): es un control de disponibilidad/DR que requiere una segunda región, un bucket réplica y un rol IAM. Los datos de laboratorio no tienen requisito de DR, y duplicarían coste y superficie.
    - `CKV2_AWS_62` (notificaciones de eventos): necesita un destino SNS/SQS/Lambda que no existe. No aporta confidencialidad.
- **Por qué reduce el riesgo:** el bucket deja de ser accesible públicamente por ACL o por política, y cualquier cambio futuro que intente abrirlo queda bloqueado por el *public access block*. Los datos quedan cifrados con una clave controlada y auditable, y se pueden recuperar ante borrados.
- **Resultado del nuevo análisis** (`evidence/05-checkov-despues.png`): `Passed checks: 19, Failed checks: 0, Skipped checks: 3`. Checkov sigue mostrando las 3 excepciones como `SKIPPED`, junto con su motivo (`Suppress comment`), así que no quedan ocultas.
- *Nota técnica:* los motivos de las excepciones se escribieron en ASCII porque Checkov en Windows decodificaba mal las tildes (`replicaciÃ³n`) en la salida.

### 3.3 Trivy: dependencias vulnerables
- **Causa:** `requirements.txt` fijaba `urllib3==1.25.3` (2019). A eso se sumaban paquetes de la imagen base `python:3.11-slim`: copias de `jaraco.context` y `wheel` vendorizadas por `setuptools`, y paquetes de Debian 13.8.
- **Cambio realizado:**
  - `requirements.txt`: `urllib3==2.8.0`. Es la versión estable más reciente y la **mínima** que corrige las 7 CVE: CVE-2026-97689 requiere 2.8.0. Se publicó el 2026-09-15 (más de dos meses de madurez), no está retirada y requiere Python ≥ 3.10, compatible con la imagen 3.11. La versión se fija con `==` para que los builds sean reproducibles.
  - `Dockerfile`:
    - `apt-get update && apt-get upgrade -y` aplica los parches de Debian publicados después de la imagen base, como `libzstd1`.
    - `pip uninstall -y setuptools wheel` retira paquetes que no se usan en ejecución y que contenían las copias vulnerables de `jaraco.context` y `wheel`.
    - `USER appuser` (uid 10001): el contenedor ya no corre como root. El propio build avisaba de ello (`Running pip as the 'root' user`).
- **Verificación funcional:** `pip list` en la imagen → `packaging 26.4, pip 24.0, urllib3 2.8.0`. `id` → `uid=10001(appuser)`. La app arranca con la variable y falla de forma controlada sin ella.
- **Resultado del nuevo análisis** (`evidence/06-trivy-despues.png`):
  - **Python: 9 → 0.** `urllib3-2.8.0`, `pip-24.0` y `packaging-26.4` limpios.
  - **Debian: 54 → 53 HIGH**, 0 CRITICAL: se corrigió `libzstd1`.
- **Hallazgos que permanecen y su justificación:** las 53 entradas corresponden a **13 CVE únicas en 21 paquetes del sistema base, ninguna con versión corregida publicada por Debian** (46 `affected`, 7 `fix_deferred`). Se verificó con `trivy image --ignore-unfixed`, que devuelve 0.

  | Paquetes | CVE | Estado |
  |---|---|---|
  | util-linux, mount, bsdutils, login, libblkid1, libmount1, libsmartcols1, libuuid1, liblastlog2-2 | CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410 | affected |
  | libsqlite3-0 | CVE-2026-119373, CVE-2026-119374, CVE-2026-119379 | affected |
  | openssl, libssl3t64, openssl-provider-legacy | CVE-2026-107494, CVE-2026-124709 | fix_deferred |
  | perl-base | CVE-2026-9538 | fix_deferred |
  | ncurses-base, ncurses-bin, libncursesw6, libtinfo6 | CVE-2025-69720 | affected |
  | libsystemd0, libudev1 | CVE-2026-16742 | affected |
  | libacl1 | CVE-2026-54369 | affected |

  Desde el proyecto no hay ninguna versión a la que actualizar. Su explotabilidad aquí es baja: la app no monta sistemas de archivos, no usa SQLite, no habla QUIC, no procesa archivos tar con Perl y corre como usuario sin privilegios. No obstante, **siguen siendo riesgo residual**, no se ocultan y CI los sigue mostrando (sección 4). Se mitigarán cuando Debian publique los parches: basta con reconstruir, porque el `Dockerfile` ya aplica `apt-get upgrade`. A medio plazo se podría pasar a una imagen base mínima (ver 5.4).

## 4. Integración continua

### 4.1 Eventos y jobs (`.github/workflows/security.yml`)
El workflow se dispara con `pull_request` hacia `main` y con `push` a `main`. Los tres jobs corren en paralelo en `ubuntu-latest`:

| Job | Qué hace | Cuándo falla |
|---|---|---|
| `gitleaks` (Detectar secretos) | `actions/checkout` con `fetch-depth: 0`, porque necesita el historial, y después `gitleaks-action`. En un PR analiza los commits del PR; en un push, los commits enviados. Usa automáticamente el `.gitleaks.toml` del repositorio. | Si encuentra un secreto en los commits analizados. |
| `checkov` (Analizar Terraform) | `checkov-action` sobre `infra/` con `framework: terraform`. Respeta las excepciones `#checkov:skip` justificadas. | Con cualquier política en FAILED (`soft_fail` desactivado). |
| `trivy` (Analizar imagen) | Construye la imagen con la etiqueta `${{ github.sha }}` y ejecuta Trivy dos veces: (1) **informe completo** de HIGH/CRITICAL, no bloqueante, para que todo hallazgo quede visible; (2) **puerta bloqueante** con `ignore-unfixed: true`. | El paso 2 falla si hay HIGH/CRITICAL con versión corregida disponible, es decir, accionables. |

### 4.2 Problemas detectados en el workflow original y cambios aplicados
1. **`aquasecurity/trivy-action@0.28.0` ya no existe.** `git ls-remote` muestra `v0.28.0` pero no `0.28.0`, así que el job habría fallado al resolver la acción. Además, en marzo de 2026 se secuestraron las etiquetas 0.0.1–0.34.2 de `trivy-action` para distribuir código malicioso que robaba secretos del runner (CVE-2026-33634 / GHSA-69fq-xp46-6x23). → Se fijó `v0.36.0` por su **SHA de commit** `ed142fd…`, con Trivy `v0.70.0` explícito, fuera del rango de binarios maliciosos 0.69.4–0.69.6.
2. **Etiquetas mutables en todas las acciones.** → Todas se fijan por SHA completo, con la versión en un comentario: `actions/checkout` v4.3.1, `gitleaks-action` v2.3.9, `checkov-action` v12.3140.0 (con más de dos semanas de antigüedad; se descartaron versiones de los últimos días) y `trivy-action` v0.36.0.
3. **Permisos de `GITHUB_TOKEN`.** El original ya era razonable: `contents: read` global y nada más. Se afinó así:
   - `permissions: {}` a nivel global, de modo que un job nuevo no hereda nada.
   - `contents: read` por job.
   - `pull-requests: read` **solo** en `gitleaks`, que consulta la lista de commits del PR.
   - `GITLEAKS_ENABLE_COMMENTS: "false"`, para no necesitar `pull-requests: write`.
   - `persist-credentials: false` en `checkout`, para que el token no quede guardado en `.git/config` al alcance de pasos posteriores (como el `docker build`).
   - Ningún job tiene permisos de escritura.
4. **Puerta de Trivy imposible de superar.** Con `exit-code: '1'` sobre todas las HIGH, el job fallaría siempre por las 53 vulnerabilidades de Debian sin parche. Una puerta que siempre está en rojo acaba ignorándose o desactivándose. → Se separó en un informe completo (transparencia) y una puerta sobre lo accionable. Esta es la **única excepción del pipeline**, y se limita a vulnerabilidades sin corrección publicada: si mañana Debian publica un parche, la puerta fallará hasta que se reconstruya la imagen.
5. Verificación del YAML: `checkov -d .github --framework github_actions` → `Passed checks: 48, Failed checks: 0`.

### 4.3 Resultado esperado y resultado real del Pull Request

| Job | Estado inicial (análisis del workflow y del código originales) | Esperado tras las correcciones | Resultado real en GitHub |
|---|---|---|---|
| gitleaks | **Verde engañoso**: en un PR solo analiza los commits nuevos, y con la regla por defecto tampoco detectaba el token (falso negativo por entropía). | Verde: los commits del PR no añaden secretos, y la eliminación de una línea no es un hallazgo. | ✅ **Success**: job "Detectar secretos", 9 s |
| checkov | Rojo: 12 políticas fallidas. | Verde: 19 aprobadas y 3 omitidas con justificación. | ✅ **Success**: job "Analizar Terraform", 17 s |
| trivy | Rojo: no resuelve `trivy-action@0.28.0`. Si la resolviera, fallaría por las 63 HIGH. | Verde en la puerta (0 HIGH con parche), con las HIGH sin parche visibles en el paso de informe. | ✅ **Success**: job "Analizar imagen", 35 s |

**Resultado real:** ejecución **#2** del workflow "Security as Code" (`security.yml`), disparada por el evento `pull_request` al abrir el PR #1 desde `feature/security-lab`. Estado global **Success**, duración total 38 s, con 1 artefacto generado. En el PR, GitHub muestra "All checks have passed — 3 successful checks" y "No conflicts with base branch".

Interpretación:
- El verde se obtuvo **sin desactivar ningún control**: Gitleaks usa la regla endurecida, Checkov respeta solo las 3 excepciones por recurso y la puerta de Trivy sigue fallando ante cualquier HIGH/CRITICAL con parche.
- Las capturas no muestran el detalle de los logs de cada paso. Por eso el número exacto de HIGH sin parche que listó el paso de informe de Trivy en CI no queda evidenciado aquí. Puede diferir del local (53), porque CI usa Trivy v0.70.0 y la base de datos vigente en el momento de la ejecución.
- Que el job de Gitleaks esté en verde **no** significa que el historial esté limpio: en un PR solo analiza los commits del PR, y el token ficticio sigue en `74b291a` (sección 3.1).

Evidencias: [`evidence/07-github-actions.png`](../evidence/07-github-actions.png) (resumen de la ejecución) y [`evidence/08-pull-request.png`](../evidence/08-pull-request.png) (estado de checks del PR).

## 5. Decisiones del desarrollador

1. **No reescribir el historial Git** (recomendación del procedimiento de Gitleaks y del README para incidentes reales). Con `git filter-repo` se podría eliminar `74b291a`, pero eso cambia el hash de todos los commits, deja de coincidir con el historial del repositorio original del curso, rompe el PR, y destruye la trazabilidad que el laboratorio evalúa. Como el valor es ficticio y no concede acceso a nada, el riesgo real es nulo. Se deja documentado en lugar de ocultarlo con un `.gitleaksignore`. En un caso real el orden sería: revocar y rotar → evaluar el uso indebido → limpiar el historial de forma coordinada.
2. **Endurecer Gitleaks en lugar de aceptar el "no leaks found".** El resultado inicial en verde era un falso negativo. En vez de "inyectar" un token de alta entropía para que el escáner lo viera, o de ignorar el problema, se añadió una regla que extiende la configuración por defecto. Coste asumido: posibles falsos positivos con ejemplos `ghp_…` en documentación, que se gestionarían con excepciones por *fingerprint*.
3. **Excepciones de Checkov acotadas y visibles** (`CKV_AWS_18`, `CKV_AWS_144`, `CKV2_AWS_62`), en lugar de crear infraestructura de relleno (un bucket de logs, una réplica, un topic SNS) solo para obtener cero alertas, lo que añadiría coste y superficie de ataque sin un requisito que lo justifique. También se descartó `--skip-check` en la línea de comandos o en el workflow, porque aplicaría la excepción a todos los recursos.
4. **No cambiar la imagen base ni fijarla por digest en esta entrega.** Una imagen *distroless* o `-alpine` reduciría la mayoría de las 53 CVE de Debian, pero cambia la libc y las herramientas disponibles, y requiere pruebas que exceden el alcance del laboratorio. Fijar por digest mejora la reproducibilidad, pero congela las vulnerabilidades si no se acompaña de un bot de actualización (Dependabot/Renovate). Quedan como recomendación.
5. **No usar `.trivyignore` ni `--ignore-unfixed` global** (una "solución" rápida para ver el job en verde). Se optó por dos pasos: informe completo y puerta sobre lo accionable. Así ninguna CVE desaparece del registro de CI.
6. **`urllib3==2.8.0` fijado con `==`** en lugar de `>=2.8.0`: builds reproducibles y actualizaciones explícitas y revisables en un PR. Se eligió la versión mínima que corrige todas las CVE, que además es la estable más reciente con más de dos meses de publicación. Salta de la rama 1.x a la 2.x, cosa que aquí es segura porque la aplicación no usa la API de `urllib3` directamente. En un proyecto real habría que revisar los cambios incompatibles de la 2.0.

## 6. Evidencias

| # | Archivo | Contenido |
|---|---|---|
| 00 | [`evidence/00-trivy-db-preparacion.png`](../evidence/00-trivy-db-preparacion.png) | Descarga de la base de datos de Trivy (preparación) |
| 01 | [`evidence/01-gitleaks-antes.png`](../evidence/01-gitleaks-antes.png) | Gitleaks antes: configuración por defecto (falso negativo + traza) y configuración endurecida (hallazgo) |
| 02 | [`evidence/02-checkov-antes.png`](../evidence/02-checkov-antes.png) | Checkov antes: 5 aprobadas / 12 fallidas |
| 03 | [`evidence/03-trivy-antes.png`](../evidence/03-trivy-antes.png) | `docker build` + Trivy antes: Debian 54 HIGH, Python 9 HIGH |
| 04 | [`evidence/04-gitleaks-despues.png`](../evidence/04-gitleaks-despues.png) | Gitleaks después + prueba local de la app |
| 05 | [`evidence/05-checkov-despues.png`](../evidence/05-checkov-despues.png) | Checkov después: 19 aprobadas / 0 fallidas / 3 omitidas con justificación |
| 06 | [`evidence/06-trivy-despues.png`](../evidence/06-trivy-despues.png) | Trivy después: Python 0, Debian 53 (sin parche) |
| 07 | [`evidence/07-github-actions.png`](../evidence/07-github-actions.png) | GitHub Actions: ejecución #2 en Success, con los 3 jobs en verde |
| 08 | [`evidence/08-pull-request.png`](../evidence/08-pull-request.png) | PR #1: "All checks have passed — 3 successful checks" |

Los logs de texto equivalentes están en `evidence/logs/`.

![Gitleaks antes](../evidence/01-gitleaks-antes.png)
![Gitleaks después](../evidence/04-gitleaks-despues.png)
![Checkov antes](../evidence/02-checkov-antes.png)
![Checkov después](../evidence/05-checkov-despues.png)
![Trivy antes](../evidence/03-trivy-antes.png)
![Trivy después](../evidence/06-trivy-despues.png)
![GitHub Actions](../evidence/07-github-actions.png)
![Pull Request](../evidence/08-pull-request.png)

## 7. Reflexión

**1. ¿Qué diferencia hay entre encontrar un problema y prevenir que vuelva a introducirse?**
Encontrarlo es una foto. Prevenirlo es un mecanismo. Ejecutar los escáneres en local resolvió los hallazgos de hoy, pero lo que impide que reaparezcan es convertirlos en controles automáticos y obligatorios:
- el workflow en cada PR, con protección de rama que exija los checks en verde;
- la regla `github-pat-any-entropy` versionada en `.gitleaks.toml`;
- el *public access block*, que aunque alguien añada una ACL pública mañana, AWS la ignora;
- la puerta de Trivy, que fallará cuando aparezca una vulnerabilidad con parche.

La prevención más barata llega aún antes, con un *pre-commit hook* de Gitleaks: el secreto nunca entra en el historial, que es justo lo que no se puede deshacer.

**2. ¿Qué riesgos no cubren estos tres escáneres?**
- **Vulnerabilidades del propio código** (inyección, autorización rota, lógica de negocio): requieren SAST (Semgrep, CodeQL), revisión de código y pruebas.
- **Comportamiento en ejecución** (configuración real desplegada, *drift* respecto al Terraform, permisos IAM efectivos): requieren DAST, CSPM y AWS Config.
- **Secretos que no siguen un patrón conocido** o de baja entropía: el propio laboratorio demostró que las reglas por defecto de Gitleaks no los ven.
- **Dependencias maliciosas** sin CVE (typosquatting) y **cadena de suministro de CI/CD**: el caso de `trivy-action` lo ilustra. El escáner de seguridad fue el vector de ataque, y ninguna de estas herramientas lo habría detectado.
- **Vulnerabilidades de día cero o aún sin publicar en la base de datos**: Trivy solo conoce lo que ya está catalogado, y su resultado depende de la fecha de la base de datos.
- **Riesgos organizativos**: gestión de accesos, rotación de credenciales, respuesta a incidentes, formación.

**3. ¿Por qué no basta con que el pipeline esté en verde?**
Porque el verde solo significa "ninguna regla configurada se activó sobre lo analizado". Este laboratorio dio tres ejemplos:
- Gitleaks estaba en verde con un token en el código (falso negativo por entropía).
- Checkov marcaba `CKV_AWS_375` como PASSED con una ACL `public-read`.
- El job de Gitleaks en un PR no mira el historial previo.

El verde también se puede fabricar: desactivando reglas, con `soft_fail`, `--skip-check` global, `.trivyignore` sin revisar o `continue-on-error`. Y cuenta muy poco sobre lo que los escáneres no cubren (pregunta 2). El verde es una condición necesaria, no una prueba de seguridad. Hay que interpretar los resultados, revisar periódicamente las excepciones y medir también lo que no se escanea.

**4. ¿Qué control agregarías a un proyecto real y por qué?**
Lo prioritario sería **protección de la rama `main` con checks obligatorios, más actualización automática de dependencias y acciones (Dependabot o Renovate) que mantenga los pins por SHA**:
- Sin protección de rama, todo el pipeline es opcional: cualquiera puede fusionar en rojo o hacer push directo.
- Los pins por SHA, que hoy protegen contra etiquetas secuestradas, sin un bot que los actualice se convierten en dependencias obsoletas y vulnerables.

A continuación añadiría:
- un *pre-commit hook* de Gitleaks y el *secret scanning* con *push protection* de GitHub, que bloquean el secreto antes de que llegue al historial;
- SAST (CodeQL o Semgrep) para cubrir el código propio;
- firma y SBOM de la imagen (cosign + `trivy --format cyclonedx`), para verificar qué se despliega.
