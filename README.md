# Auditor de Seguridad para Dockerfiles y Manifiestos Kubernetes (CIS Benchmarks)

[![CI](https://github.com/codeuserbelike/auditor-seguridad-docker-k8s/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/auditor-seguridad-docker-k8s/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![CIS Docker](https://img.shields.io/badge/CIS%20Docker-Benchmark%20v1.6-2496ED?logo=docker&logoColor=white)
![CIS Kubernetes](https://img.shields.io/badge/CIS%20K8s-v1.8%20%26%20PSS%20Restricted-326CE5?logo=kubernetes&logoColor=white)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Container%20Security-0ea5e9)
![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)

Herramienta **100% offline y defensiva** de **Seguridad en Contenedores y Kubernetes (DevSecOps Shift-Left)** escrita en Python para auditar estáticamente archivos **Dockerfile** y manifiestos **Kubernetes YAML** (`Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `CronJob`) mediante `yaml.safe_load_all`, mapeada a **CIS Docker Benchmark v1.6**, **CIS Kubernetes Benchmark v1.8** y **Pod Security Standards (Restricted)**.

Incluye motor de puntuación `0–100 (A–F)`, exportación estructurada en JSON, 3 visualizaciones ejecutivas en modo oscuro, reporte HTML protegido contra XSS y compuerta **CI Gate** (`--fail-on-critical`).

---

## El Problema en Seguridad de Contenedores y DevSecOps

Los contenedores comparten el mismo **kernel Linux** del nodo anfitrión. Un error de configuración en el `Dockerfile` o en el manifiesto YAML de Kubernetes antes del despliegue puede convertir una vulnerabilidad de aplicación en un compromiso completo del nodo o del clúster:

1. **Riesgo de *Container Breakout* y escalada de privilegios**: ejecutar contenedores como `root` (`USER root` / `runAsUser: 0`), habilitar `privileged: true`, compartir namespaces del host (`hostNetwork`, `hostPID`, `hostIPC`), dejar `allowPrivilegeEscalation` activo o agregar capacidades peligrosas del kernel como `SYS_ADMIN` y `NET_ADMIN`.
2. **Cadena de suministro y secretos expuestos**: usar imágenes mutables (`:latest` o sin etiqueta), descargar scripts remotos con `ADD` o `curl ... | bash`, o quemar credenciales en `ENV`/`ARG` (visibles en `docker history`) y en `env[].value` en lugar de `valueFrom.secretKeyRef`.
3. **Inmutabilidad y disponibilidad (DoS)**: dejar el sistema de archivos raíz escribible (`readOnlyRootFilesystem: false`), omitir sondas `HEALTHCHECK` y desplegar pods sin `resources.limits` de CPU/memoria (efecto *noisy neighbor* / agotamiento del nodo).

Este proyecto aplica **Shift-Left Security**: detecta y bloquea estas malas configuraciones localmente y en CI/CD **sin conectarse a ningún daemon Docker ni a un clúster Kubernetes real**.

---

## Arquitectura del Pipeline DevSecOps

```mermaid
flowchart LR
    A["Dockerfiles y Manifiestos K8s (.yaml)"] --> B["Módulo 1: Dockerfile Auditor (CIS Docker v1.6)"]
    A --> C["Módulo 2: Kubernetes Auditor (yaml.safe_load_all · CIS K8s v1.8 / PSS)"]

    B --> D["Motor de Postura y Puntuación (0-100 / A-F)"]
    C --> D

    D --> E["3 Gráficos PNG (docs/img/)"]
    D --> F["Reporte HTML Modo Oscuro (XSS-Escaped)"]
    D --> G["Resumen JSON (reports/resumen_docker_k8s.json)"]
    D --> H{"CI Gate (--fail-on-critical)"}
    H -- "CRITICAL > 0" --> I["Exit Code 1 (Bloquea Merge/Deploy)"]
    H -- "CRITICAL = 0" --> J["Exit Code 0 (Aprobado)"]
```

---

## Módulos y Controles CIS Evaluados

| Módulo | Archivo | Controles Evaluados | Severidad |
| :--- | :--- | :--- | :--- |
| **1. Dockerfile Auditor** | [`src/dockerfile_auditor.py`](src/dockerfile_auditor.py) | **CIS Docker v1.6** (con soporte multi-stage): `CIS-D-4.1` (sin `USER` no-root / `USER root` / `0`), `CIS-D-4.7` (`:latest` o sin tag en `FROM`, excluyendo `scratch` y alias de etapa), `CIS-D-4.9` (uso de `ADD` en lugar de `COPY`), `CIS-D-4.10` (secretos literales en `ENV`/`ARG`), `CIS-D-4.6` (ausencia de `HEALTHCHECK`), `CIS-D-RUN` (`curl/wget \| sh/bash`, `sudo`, `chmod 777`). | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| **2. Kubernetes YAML Auditor** | [`src/k8s_auditor.py`](src/k8s_auditor.py) | **CIS K8s v1.8 & PSS Restricted** (parsing seguro con `yaml.safe_load_all` sobre `Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `CronJob`): `CIS-K-5.2.1` (`privileged: true`), `CIS-K-5.2.4` (`hostNetwork`/`hostPID`/`hostIPC`), `CIS-K-5.2.5` (`allowPrivilegeEscalation != false`), `CIS-K-5.2.6` (`runAsNonRoot != true` o `runAsUser: 0`), `CIS-K-5.2.8` (`SYS_ADMIN`/`NET_ADMIN`/`ALL` o falta `drop: ["ALL"]`), `CIS-K-RFS` (`readOnlyRootFilesystem != true`), `CIS-K-RES` (sin `resources.limits`), `CIS-K-IMG` (`:latest`/sin tag), `CIS-K-SEC` (secretos en texto plano en `env[].value`). | `CRITICAL`, `HIGH`, `MEDIUM` |
| **3. Reportes y Visualización** | [`src/charts.py`](src/charts.py), [`src/html_report.py`](src/html_report.py) | Exporta `reports/resumen_docker_k8s.json`, genera 3 gráficos PNG en `docs/img/` y construye `output/reporte_docker_k8s.html` en modo oscuro con escape estricto `html.escape(..., quote=True)` contra XSS. | Reporting seguro |
| **4. CI/CD y SAST** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Ejecuta `pytest` (6 pruebas unitarias), corre `python main.py` end-to-end y ejecuta análisis SAST con **Bandit** (`bandit -r src main.py -ll`) con **0 hallazgos**. | DevSecOps Gate |

---

## Resultados Reales de la Auditoría (`samples/`)

Al ejecutar `python main.py` sobre el laboratorio sintético incluido (`2` Dockerfiles + `2` manifiestos multi-documento Kubernetes YAML de una API bancaria de pagos), el auditor produjo:

- **Puntaje Global de Postura CIS:** `50 / 100` (**Nota F**)
- **Activos Auditados:** `4` (**2 vulnerables con hallazgos**, **2 hardened de referencia con `100/100` Nota A**)
- **Total de Hallazgos:** `19` (**7 CRITICAL**, **7 HIGH**, **4 MEDIUM**, **1 LOW**)
- **Estado CI Gate (`--fail-on-critical`):** `BLOQUEADO` (código de salida `1` al detectar `7` hallazgos críticos)

### Comparativa por Activo (Vulnerable vs. Hardened)

| Archivo Auditado | Módulo | Hallazgos | Críticos | Puntaje (0–100) | Nota | Estado |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `deployment_vulnerable.yaml` | Kubernetes YAML Auditor | 10 | 4 | **0** | **F** | Vulnerable (Crítico) |
| `Dockerfile.vulnerable` | Dockerfile Security Auditor | 9 | 3 | **0** | **F** | Vulnerable (Crítico) |
| `Dockerfile.hardened` | Dockerfile Security Auditor | 0 | 0 | **100** | **A** | **Hardened (Referencia)** |
| `deployment_hardened.yaml` | Kubernetes YAML Auditor | 0 | 0 | **100** | **A** | **Hardened (Referencia)** |

### Detalle de los 15 Controles CIS Detectados

| Control CIS | Benchmark | Severidad | Conteo | Evidencia Sintética Detectada |
| :--- | :--- | :---: | :---: | :--- |
| `CIS-D-4.1` | CIS Docker v1.6 | `CRITICAL` | 1 | `USER root` explícito en la etapa final de `Dockerfile.vulnerable` |
| `CIS-D-4.10` | CIS Docker v1.6 | `CRITICAL` | 2 | Valores literales sintéticos en `ENV DB_PASSWORD` y `ARG PAYMENT_API_KEY` |
| `CIS-K-5.2.1` | CIS K8s v1.8 / PSS | `CRITICAL` | 1 | `securityContext.privileged: true` en `containers[pagos-api]` |
| `CIS-K-5.2.4` | CIS K8s v1.8 / PSS | `CRITICAL` | 1 | `hostNetwork: true, hostPID: true` en `Deployment/pagos-api-vulnerable` |
| `CIS-K-SEC` | CIS K8s v1.8 / PSS | `CRITICAL` | 2 | `DB_PASSWORD` y `GATEWAY_API_TOKEN` en texto plano (`env[].value` sin `secretKeyRef`) |
| `CIS-D-4.7` | CIS Docker v1.6 | `HIGH` | 1 | `FROM python:latest` (etiqueta mutable sin versión ni digest) |
| `CIS-D-RUN` | CIS Docker v1.6 | `HIGH` | 2 | `curl ... \| bash`, `sudo apt-get update` y `chmod -R 777 /app` |
| `CIS-K-5.2.5` | CIS K8s v1.8 / PSS | `HIGH` | 1 | `securityContext.allowPrivilegeEscalation: True` |
| `CIS-K-5.2.6` | CIS K8s v1.8 / PSS | `HIGH` | 1 | `runAsUser: 0, runAsNonRoot: False` |
| `CIS-K-5.2.8` | CIS K8s v1.8 / PSS | `HIGH` | 1 | `capabilities.add: [NET_ADMIN, SYS_ADMIN]` y ausencia de `capabilities.drop: ["ALL"]` |
| `CIS-K-IMG` | CIS K8s v1.8 / PSS | `HIGH` | 1 | `image: registry.banco-demo.local/pagos-api:latest` |
| `CIS-D-4.9` | CIS Docker v1.6 | `MEDIUM` | 2 | Uso de `ADD` con URL remota (`https://...`) y con archivo local (`app.py`) |
| `CIS-K-RFS` | CIS K8s v1.8 / PSS | `MEDIUM` | 1 | `securityContext.readOnlyRootFilesystem: False` |
| `CIS-K-RES` | CIS K8s v1.8 / PSS | `MEDIUM` | 1 | Ausencia de `resources.limits.cpu` y `resources.limits.memory` |
| `CIS-D-4.6` | CIS Docker v1.6 | `LOW` | 1 | Ausencia de instrucción `HEALTHCHECK` activa en `Dockerfile.vulnerable` |

---

## Visualizaciones Generadas

### 1. Distribución de Hallazgos por Severidad (Docker vs. Kubernetes)
![Distribución de hallazgos por severidad](docs/img/01_hallazgos_por_severidad.png)

### 2. Controles CIS Docker v1.6 y CIS Kubernetes v1.8 / PSS Detectados
![Controles CIS Docker y Kubernetes](docs/img/02_controles_cis_docker_k8s.png)

### 3. Comparativa de Postura CIS: Infraestructura Vulnerable vs. Hardened
![Comparativa vulnerable vs hardened](docs/img/03_vulnerable_vs_hardened.png)

---

## Cómo Ejecutar

### 1. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 2. Ejecutar la auditoría completa sobre `samples/`

```bash
python main.py
```

Esto genera:
- `reports/resumen_docker_k8s.json` (resumen estructurado y lista completa de hallazgos)
- `output/reporte_docker_k8s.html` (reporte interactivo en modo oscuro, protegido contra XSS)
- `docs/img/01_hallazgos_por_severidad.png`, `02_controles_cis_docker_k8s.png` y `03_vulnerable_vs_hardened.png`

### 3. Auditar rutas personalizadas y activar el CI Gate DevSecOps

```bash
python main.py --docker-dir ruta/docker --k8s-dir ruta/k8s --fail-on-critical
```

Con `--fail-on-critical`, el proceso finaliza con código de salida `1` si existe al menos un hallazgo `CRITICAL` (ideal para bloquear Pull Requests en GitHub Actions, GitLab CI o Jenkins).

### 4. Ejecutar pruebas unitarias y verificación SAST (Bandit)

```bash
python -m pytest -v
bandit -r src main.py -ll
```

---

## Estructura del Proyecto

```text
auditor-seguridad-docker-k8s/
├── .github/
│   ├── workflows/ci.yml              # Pipeline CI: pytest + main.py + Bandit SAST
│   └── dependabot.yml                # Actualizaciones semanales pip y GitHub Actions
├── docs/img/                         # Gráficos ejecutivos PNG generados por matplotlib
├── output/                           # Reporte HTML en modo oscuro (ignorado en git)
├── reports/
│   └── resumen_docker_k8s.json       # Resultados reales exportados en JSON
├── samples/
│   ├── docker/
│   │   ├── Dockerfile.vulnerable     # Laboratorio sintético con 9 hallazgos CIS
│   │   └── Dockerfile.hardened       # Referencia multi-stage non-root (100/100 A)
│   └── k8s/
│       ├── deployment_vulnerable.yaml # API bancaria de pagos mal configurada (10 hallazgos)
│       └── deployment_hardened.yaml   # Referencia PSS Restricted (100/100 A)
├── src/
│   ├── models.py                     # Dataclasses y motor de puntuación CIS (0-100 / A-F)
│   ├── dockerfile_auditor.py         # Módulo 1: CIS Docker Benchmark v1.6
│   ├── k8s_auditor.py                # Módulo 2: CIS K8s v1.8 & PSS (yaml.safe_load_all)
│   ├── charts.py                     # Generador de 3 gráficos PNG en modo oscuro
│   └── html_report.py                # Generador de reporte HTML con escape XSS estricto
├── tests/
│   └── test_auditor.py               # 6 pruebas unitarias pytest
├── main.py                           # CLI principal y CI Gate (--fail-on-critical)
├── GUIA_APRENDIZAJE.md               # Guía técnica y 9 preguntas de entrevista DevSecOps
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Guía de Estudio y Entrevistas Técnicas

Consulta [`GUIA_APRENDIZAJE.md`](GUIA_APRENDIZAJE.md) para profundizar en namespaces y cgroups de Linux, vectores de *container breakout*, Dockerfiles *multi-stage non-root*, *Pod Security Standards* (Baseline vs. Restricted), comparativa frente a Trivy/Hadolint/Kube-bench y **9 preguntas frecuentes de entrevistas en Ciberseguridad y DevSecOps**.

---

## Aviso Legal y Uso Defensivo

Esta herramienta opera de forma **100% offline y defensiva** sobre archivos estáticos locales (Dockerfiles y manifiestos YAML). Todas las configuraciones y credenciales presentes en `samples/` son **completamente sintéticas y ficticias**, diseñadas exclusivamente con fines educativos, de aprendizaje DevSecOps y de auditoría preventiva.

---

**Autor:** Orlando Mo Chen — Ingeniería de Sistemas, Universidad de Cartagena (Colombia) · Licencia [MIT](LICENSE)
