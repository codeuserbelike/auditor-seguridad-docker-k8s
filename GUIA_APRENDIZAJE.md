# Guía de Aprendizaje — Seguridad en Contenedores, Docker y Kubernetes (DevSecOps)

Guía de estudio técnico diseñada para **Orlando Mo Chen** (Ingeniería de Sistemas, Universidad de Cartagena) como complemento de `auditor-seguridad-docker-k8s` para entrevistas de **Ciberseguridad**, **Cloud Security** y **DevSecOps**.

---

## 1. Cómo Funcionan Realmente los Contenedores: Namespaces y Cgroups en Linux

Un error muy común en entrevistas es describir un contenedor como una "máquina virtual liviana". **No lo es.** Un contenedor es simplemente un **proceso normal de Linux** aislado mediante primitivas del kernel anfitrión:

| Primitiva del Kernel | Qué hace | Qué pasa si se rompe o se comparte con el host |
| :--- | :--- | :--- |
| **Linux Namespaces** (`PID`, `NET`, `MNT`, `IPC`, `UTS`, `USER`, `CGROUP`) | Controlan **qué puede ver** un proceso (su árbol de procesos, interfaces de red, puntos de montaje, memoria compartida y tabla de usuarios). | Al activar `hostPID: true`, `hostNetwork: true` o `hostIPC: true` (`CIS-K-5.2.4`), se desactiva ese aislamiento y el contenedor ve procesos, sockets o tráfico del nodo anfitrión. |
| **Control Groups (`cgroups v2`)** | Controlan **cuántos recursos puede consumir** un proceso (CPU, memoria RAM, I/O de disco, número máximo de PIDs). | Si un contenedor en Kubernetes no define `resources.limits.cpu` y `resources.limits.memory` (`CIS-K-RES`), un bug o ataque de denegación de servicio puede agotar la RAM del nodo (*OOM Killer*) y derribar otros pods críticos (*noisy neighbor*). |
| **Linux Capabilities** | Dividen los poderes absolutos del usuario `root` en permisos granulares del kernel (ej. `CAP_NET_BIND_SERVICE`, `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`). | Dejar capacidades innecesarias o agregar `SYS_ADMIN`/`NET_ADMIN` (`CIS-K-5.2.8`) devuelve poderes equivalentes a `root` en el kernel. |
| **Seccomp & AppArmor / SELinux** | Restringen **qué llamadas al sistema (`syscalls`)** y qué rutas/etiquetas puede invocar el proceso. | Sin `seccompProfile: RuntimeDefault`, un atacante puede explotar syscalls poco usadas del kernel para escapar del contenedor. |

**Idea clave para recordar:** Todos los contenedores de un nodo comparten el **mismo kernel Linux**. Si un proceso escapa del aislamiento, compromete el nodo completo y potencialmente todos los secretos de los demás pods en ese nodo.

---

## 2. Riesgos de *Container Breakout* (Escape de Contenedor)

En `src/k8s_auditor.py` y `src/dockerfile_auditor.py` detectamos los principales vectores que convierten un RCE dentro de la app en control total del nodo:

1. **`securityContext.privileged: true` (`CIS-K-5.2.1`)**:
   - Desactiva prácticamente todo el aislamiento: otorga casi todas las *Linux capabilities*, deshabilita seccomp/AppArmor y expone los dispositivos del host en `/dev` (incluyendo el disco físico del nodo, ej. `/dev/sda1`).
   - Con `privileged: true`, un atacante puede montar el disco del host en un directorio temporal y leer `/etc/shadow`, claves SSH o el certificado de `kubelet` en segundos.
2. **`hostPID: true` / `hostNetwork: true` / `hostIPC: true` (`CIS-K-5.2.4`)**:
   - **`hostPID: true`**: permite listar procesos del host vía `/proc` e inspeccionar variables de entorno o inyectar código si además hay privilegios altos (`CAP_SYS_PTRACE`).
   - **`hostNetwork: true`**: expone la pila de red del nodo, permitiendo escuchar tráfico en interfaces locales (`127.0.0.1`), saltarse ciertas *NetworkPolicies* o alcanzar servicios internos del nodo.
   - **`hostIPC: true`**: permite acceder a segmentos de memoria compartida del host o de otros contenedores en el mismo namespace IPC.
3. **`CAP_SYS_ADMIN` y `CAP_NET_ADMIN` (`CIS-K-5.2.8`)**:
   - `CAP_SYS_ADMIN` es conocida como el "nuevo `root`" en Linux porque abarca decenas de operaciones privilegiadas (como `mount`, administración de `cgroups` y manipulación de namespaces) usadas habitualmente en técnicas documentadas de escape de contenedores.
   - `CAP_NET_ADMIN` permite alterar tablas de enrutamiento, `iptables` y capturar tráfico de red (*ARP/MITM*).
   - **Regla de oro:** aplicar `capabilities.drop: ["ALL"]` y solo volver a agregar una capacidad mínima estrictamente justificada (por ejemplo, `NET_BIND_SERVICE` si de verdad requiere puerto `< 1024`, aunque es mejor escuchar en `8080`/`8443`).
4. **`allowPrivilegeEscalation: true` (por defecto si se omite) (`CIS-K-5.2.5`)**:
   - Permite que un proceso hijo adquiera más privilegios que su padre (por ejemplo, ejecutando binarios con bit `setuid`/`setgid` como `sudo` o `su`).
   - Al fijar `allowPrivilegeEscalation: false`, el kernel activa el flag `no_new_privs` en el proceso.
5. **Ejecución como `root` (`USER root` / `runAsUser: 0`) (`CIS-D-4.1`, `CIS-K-5.2.6`)**:
   - Aunque el contenedor tenga restricciones, ejecutarse como UID 0 facilita modificar archivos internos, abusar de volúmenes montados y encadenar vulnerabilidades del kernel o del runtime (`runc`).

---

## 3. Anatomía de un Dockerfile Seguro: Multi-Stage & Non-Root

Compara `samples/docker/Dockerfile.vulnerable` frente a `samples/docker/Dockerfile.hardened`:

1. **Construcción Multi-Etapa (*Multi-Stage Build*)**:
   - **Etapa 1 (`AS builder`)**: instala dependencias y compila paquetes.
   - **Etapa 2 (`AS runtime`)**: parte de una imagen limpia (`python:3.14.3-slim`) y copia únicamente los artefactos compilados (`COPY --from=builder`).
   - **Beneficio de seguridad**: reduce drásticamente el tamaño de la imagen y elimina herramientas que un atacante usaría post-explotación (`gcc`, `make`, `git`, `curl`, gestores de compilación o credenciales temporales de build).
2. **Versiones Fijas o Digests (`CIS-D-4.7`)**:
   - `FROM python:latest` rompe la reproducibilidad y puede introducir vulnerabilidades o cambios incompatibles de un día para otro.
   - Usa etiquetas específicas (`python:3.14.3-slim`) o, en entornos altamente regulados (banca/fintech), digests criptográficos inmutables (`python:3.14.3-slim@sha256:...`).
3. **Usuario Dedicado Sin Privilegios (`CIS-D-4.1`)**:
   - Crear un usuario con UID alto (`>= 10000`, ej. `10001:10001`) y shell `/usr/sbin/nologin` evita colisiones con UIDs del host y permite que Kubernetes verifique numéricamente `runAsNonRoot: true` sin fallar al resolver nombres de usuario.
4. **`COPY` en lugar de `ADD` (`CIS-D-4.9`)**:
   - `ADD` descarga URLs remotas sin validar hashes SHA-256 y descomprime archivos `.tar/.gz` silenciosamente (riesgo de *Zip Slip* o *Tar Slip*). `COPY` hace exactamente una cosa de forma predecible.
5. **Cero Secretos en `ENV` o `ARG` (`CIS-D-4.10`)**:
   - Cualquier valor en `ENV` o `ARG` queda grabado en los metadatos o capas de la imagen (recuperable con `docker history --no-trunc`). Los secretos siempre se inyectan en runtime o con BuildKit `--mount=type=secret`.
6. **Instrucciones `RUN` Seguras y `HEALTHCHECK` (`CIS-D-RUN`, `CIS-D-4.6`)**:
   - Evitar `curl ... | bash` (ejecución ciega vulnerable a MITM o compromiso del servidor remoto), `sudo` y `chmod 777`.
   - Definir `HEALTHCHECK` permite detectar procesos congelados automáticamente.

---

## 4. Kubernetes Pod Security Standards (PSS): Privileged vs. Baseline vs. Restricted

Desde Kubernetes 1.25 (reemplazando al antiguo *PodSecurityPolicy*), Kubernetes incluye **Pod Security Admission (PSA)** con tres perfiles oficiales acumulativos:

| Perfil PSS | Propósito | Qué bloquea o exige |
| :--- | :--- | :--- |
| **Privileged** | Sin restricciones (solo para infraestructura crítica de sistema como CNI o agentes de almacenamiento). | Permite todo. No debe usarse para cargas de trabajo de negocio. |
| **Baseline** | Previene escaladas de privilegios conocidas con mínima fricción operativa. | Bloquea `privileged: true`, `hostNetwork`, `hostPID`, `hostIPC`, `hostPath`, capacidades peligrosas (`SYS_ADMIN`, `NET_ADMIN`, etc.) y `hostPorts`. |
| **Restricted** *(Objetivo de este proyecto)* | Defensa en profundidad siguiendo mejores prácticas endurecidas (ideal para microservicios bancarios/fintech). | Incluye todo **Baseline** + exige `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault` (o `Localhost`) y prohíbe volúmenes peligrosos. |

Adicionalmente, nuestro auditor refuerza buenas prácticas críticas de producción:
- **`readOnlyRootFilesystem: true` (`CIS-K-RFS`)** combinado con un volumen `emptyDir` con `sizeLimit` montado solo en `/tmp` para archivos efímeros.
- **`resources.limits` (`CIS-K-RES`)** para contener abuso de CPU y RAM.
- **`valueFrom.secretKeyRef` (`CIS-K-SEC`)** para evitar secretos en texto plano dentro de repositorios GitOps.
- **`automountServiceAccountToken: false`** en `deployment_hardened.yaml`: evita que un pod comprometido use el token de la ServiceAccount montado por defecto para consultar la API de Kubernetes.

---

## 5. Shift-Left en DevSecOps: Cómo se Compara con Trivy, Hadolint y Kube-bench

En una organización madura no se usa una sola herramienta, sino **defensa en profundidad a lo largo del ciclo de vida**:

| Etapa del Pipeline | Herramienta Estándar de Industria | Qué audita | Relación con este proyecto |
| :--- | :--- | :--- | :--- |
| **1. IDE / Pre-commit / PR (Shift-Left)** | **Hadolint** (Dockerfiles) | Lint de sintaxis y buenas prácticas (reglas `DL3000+` y ShellCheck). | Equivalente al **Módulo 1 (`dockerfile_auditor.py`)**, mapeado directamente a controles CIS Docker v1.6. |
| **2. CI/CD — Escaneo IaC & Imágenes** | **Trivy** (`trivy config` / `trivy image`) / **Checkov** | Misconfigurations en Dockerfiles, Kubernetes YAML, Terraform + CVEs en paquetes del SO y dependencias (SBOM). | Nuestro auditor cubre la capa **IaC / Misconfiguration (`trivy config`)** con puntuación `0–100`, gráficos ejecutivos y CI Gate `--fail-on-critical`. |
| **3. Admission Control (Clúster)** | **Pod Security Admission**, **Kyverno** u **OPA Gatekeeper** | Rechaza en tiempo real cualquier manifiesto que viole políticas *Restricted* antes de guardarlo en `etcd`. | Las mismas reglas del **Módulo 2 (`k8s_auditor.py`)** se trasladan a políticas Kyverno/OPA en el clúster para evitar bypasses fuera de CI. |
| **4. Postura del Nodo y Control Plane** | **Kube-bench** (Aqua Security) | Evalúa la configuración real del clúster en ejecución (`kube-apiserver`, `etcd`, `kubelet`, permisos de archivos) contra CIS Kubernetes Benchmark. | Complementario: `kube-bench` audita la **infraestructura del clúster**, mientras nuestro auditor evalúa **manifiestos de aplicaciones antes del despliegue**. |
| **5. Runtime Security** | **Falco** (eBPF) | Detecta comportamiento anómalo en ejecución (ej. apertura de shell en contenedor, lectura de `/etc/shadow`). | Detecta ataques que superen las capas preventivas anteriores. |

---

## 6. Seguridad por Diseño Dentro de Este Repositorio

También puedes destacar en entrevista cómo está construido el propio auditor con prácticas seguras:
- **Zero RCE al leer YAML (`Bandit B506`):** se usa exclusivamente `yaml.safe_load_all()`. Nunca se llama a `yaml.load()`, ya que en PyYAML permite instanciar objetos Python arbitrarios si un atacante controla el YAML.
- **Zero Stored XSS en reportes HTML:** todos los valores dinámicos (rutas, evidencia, nombres de contenedores, hallazgos) se escapan con `html.escape(str(value), quote=True)` antes de renderizarse en `output/reporte_docker_k8s.html` (verificado por prueba unitaria dedicada).
- **Redacción de secretos en evidencia:** cuando se detectan credenciales en `ENV`/`ARG` o `env[].value`, el reporte registra el nombre de la variable y la longitud, evitando re-exponer el valor literal en artefactos de CI.
- **CI con SAST automatizado:** cada push/PR ejecuta `pytest`, corre el pipeline completo y valida `bandit -r src main.py -ll` con **0 alertas**.

---

## 7. Nueve Preguntas y Respuestas de Entrevista (Cybersecurity & DevSecOps)

### P1. ¿Cuál es la diferencia fundamental entre una máquina virtual y un contenedor desde el punto de vista de seguridad?
**Respuesta:** Una VM tiene su propio sistema operativo y kernel aislados por un hipervisor, lo que crea una frontera fuerte de aislamiento. Un contenedor comparte el **kernel Linux del host** y depende de *namespaces* (visibilidad), *cgroups* (límites de recursos), *capabilities* y *seccomp/AppArmor*. Por eso, una mala configuración como `privileged: true` o una vulnerabilidad en el kernel puede provocar un *container breakout* que afecte a todo el nodo.

### P2. ¿Por qué `securityContext.privileged: true` se considera un hallazgo `CRITICAL` en Kubernetes?
**Respuesta:** Porque elimina prácticamente todo el aislamiento del contenedor: concede casi todas las capacidades de `root` en el kernel, desactiva filtros seccomp/AppArmor y expone dispositivos del host bajo `/dev`. Si el servicio sufre un RCE, el atacante puede montar el sistema de archivos del nodo anfitrión y comprometer certificados de `kubelet` y secretos de otros pods.

### P3. Si ya configuré `USER 10001` en el Dockerfile, ¿por qué necesito también `runAsNonRoot: true` y `allowPrivilegeEscalation: false` en Kubernetes?
**Respuesta:** Por **defensa en profundidad** y control centralizado. Un desarrollador o un atacante con acceso al registro podría cambiar la imagen base o sobrescribir el `USER` en una actualización futura. `runAsNonRoot: true` hace que `kubelet` rechace arrancar cualquier imagen cuyo usuario efectivo sea UID 0, y `allowPrivilegeEscalation: false` activa `no_new_privs` en el kernel para impedir escaladas vía binarios `setuid`.

### P4. ¿Por qué es mala práctica usar `FROM python:latest` o `image: app:latest` en producción?
**Respuesta:** La etiqueta `:latest` es mutable: hoy puede apuntar a una versión estable y mañana a otra con vulnerabilidades, cambios incompatibles o incluso comprometida en la cadena de suministro. Además impide trazabilidad forense y rollbacks deterministas. En producción se deben fijar versiones semánticas específicas o digests inmutables (`@sha256:...`).

### P5. ¿Qué riesgo existe al usar `ARG API_KEY=...` en un Dockerfile si `ARG` "solo existe en tiempo de build"?
**Respuesta:** Es un mito común que `ARG` es seguro para secretos. Aunque la variable no esté presente en `env` en tiempo de ejecución, su valor queda registrado en texto plano en el historial de capas de la imagen (visible con `docker history --no-trunc`). Los secretos de compilación deben pasarse mediante **Docker BuildKit (`--mount=type=secret`)** para que nunca se escriban en ninguna capa.

### P6. ¿Qué ventajas de seguridad ofrece un Dockerfile *multi-stage* con `readOnlyRootFilesystem: true` en Kubernetes?
**Respuesta:** El *multi-stage build* reduce la superficie de ataque eliminando compiladores, gestores de paquetes y herramientas de red de la imagen final. Al combinarlo en Kubernetes con `readOnlyRootFilesystem: true` (y un `emptyDir` acotado solo para `/tmp`), incluso si un atacante logra ejecutar código dentro del contenedor, no puede descargar herramientas persistentes, modificar binarios ni implantar *webshells* en el sistema de archivos raíz.

### P7. ¿Qué es `capabilities.drop: ["ALL"]` y por qué lo exige Pod Security Standards (Restricted)?
**Respuesta:** Por defecto, los contenedores heredan un conjunto de capacidades Linux (`CAP_NET_RAW`, `CAP_CHOWN`, `CAP_SETUID`, etc.) que la mayoría de microservicios HTTP nunca necesitan. `drop: ["ALL"]` aplica el **Principio de Mínimo Privilegio** a nivel de kernel, eliminando todas las capacidades por defecto y obligando a justificar explícitamente cualquier excepción (como `NET_BIND_SERVICE` solo si fuera estrictamente necesario).

### P8. ¿Por qué omitir `resources.limits` en un Deployment se clasifica como riesgo de seguridad y no solo de rendimiento?
**Respuesta:** Porque impacta directamente la **Disponibilidad** de la tríada **CIA** (*Confidentiality, Integrity, Availability*). Sin `limits` de CPU y memoria, un ataque de consumo abusivo (ej. *ReDoS*, *zip bomb* o fuga de memoria) puede provocar que el pod consuma todos los recursos del nodo, activando el *OOM Killer* sobre otros pods críticos del mismo nodo (*noisy neighbor* / DoS).

### P9. ¿Cómo integrarías una herramienta como este auditor en un pipeline DevSecOps real sin frenar la productividad del equipo?
**Respuesta:** De forma progresiva y en capas:
1. **En local / Pull Request:** ejecutar el auditor en GitHub Actions en modo informativo inicial y luego activar el **CI Gate (`--fail-on-critical`)** para bloquear únicamente hallazgos `CRITICAL` (como `privileged: true`, `hostPID`, `USER root` o secretos en texto plano), mientras `HIGH`/`MEDIUM` generan comentarios accionables con remediación concreta.
2. **Complemento en CI:** combinarlo con **Trivy** (CVEs de imagen y SBOM) y **Bandit/Semgrep** (SAST del código).
3. **En el clúster:** reforzar las mismas políticas en tiempo de admisión con **Pod Security Admission (`restricted`)** o **Kyverno** para garantizar que nadie despliegue manualmente saltándose el pipeline.
