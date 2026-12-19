"""Módulo 2: Auditor de Manifiestos Kubernetes YAML (CIS K8s Benchmark v1.8 & PSS Restricted).

Utiliza exclusivamente yaml.safe_load_all() para analizar documentos YAML de forma
100% segura y offline (cero ejecución de código arbitrario, Bandit B506 limpio).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from src.dockerfile_auditor import SENSITIVE_KEY_MARKERS, is_unpinned_image
from src.models import AssetReport, Finding, build_asset_report

BENCHMARK_NAME = "CIS Kubernetes Benchmark v1.8 / PSS Restricted"
MODULE_NAME = "Kubernetes YAML Auditor"

WORKLOAD_KINDS: frozenset[str] = frozenset(
    {"Pod", "Deployment", "DaemonSet", "StatefulSet", "CronJob"}
)

DANGEROUS_CAPABILITIES: frozenset[str] = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "NET_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "DAC_OVERRIDE",
        "NET_RAW",
        "SYS_CHROOT",
    }
)


def _extract_pod_spec(document: dict[str, Any]) -> dict[str, Any] | None:
    """Obtiene el bloque PodSpec según el tipo de recurso Kubernetes."""
    kind = document.get("kind")
    spec = document.get("spec")
    if not isinstance(spec, dict):
        return None

    if kind == "Pod":
        return spec

    if kind in {"Deployment", "DaemonSet", "StatefulSet"}:
        template = spec.get("template")
        if isinstance(template, dict) and isinstance(template.get("spec"), dict):
            return template["spec"]
        return None

    if kind == "CronJob":
        job_template = spec.get("jobTemplate")
        if not isinstance(job_template, dict):
            return None
        job_spec = job_template.get("spec")
        if not isinstance(job_spec, dict):
            return None
        template = job_spec.get("template")
        if isinstance(template, dict) and isinstance(template.get("spec"), dict):
            return template["spec"]
        return None

    return None


def _is_sensitive_env_name(env_name: str) -> bool:
    """Determina si una variable de entorno K8s corresponde a un secreto."""
    normalized = env_name.upper()
    return any(marker in normalized for marker in SENSITIVE_KEY_MARKERS)


def _iter_containers(pod_spec: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Devuelve todos los contenedores (normales, init y ephemeral) del PodSpec."""
    collected: list[tuple[str, dict[str, Any]]] = []
    for section_key in ("containers", "initContainers", "ephemeralContainers"):
        entries = pod_spec.get(section_key)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    collected.append((section_key, entry))
    return collected


def _audit_pod_spec(
    kind: str,
    resource_name: str,
    pod_spec: dict[str, Any],
    file_path: str,
) -> list[Finding]:
    """Aplica las 9 reglas CIS K8s v1.8 y Pod Security Standards sobre un PodSpec."""
    findings: list[Finding] = []
    resource_ref = f"{kind}/{resource_name}"

    # CIS-K-5.2.4: Namespaces del host compartidos (hostNetwork, hostPID, hostIPC).
    enabled_host_flags = [
        flag for flag in ("hostNetwork", "hostPID", "hostIPC") if pod_spec.get(flag) is True
    ]
    if enabled_host_flags:
        findings.append(
            Finding(
                rule_id="CIS-K-5.2.4",
                benchmark=BENCHMARK_NAME,
                section="5.2 Pod Security Standards",
                severity="CRITICAL",
                asset_type="Kubernetes",
                file_path=file_path,
                target=resource_ref,
                title="Pod comparte namespaces privilegiados del nodo host",
                description=(
                    f"El recurso {resource_ref} habilita {', '.join(enabled_host_flags)}. "
                    "Compartir namespaces de red, procesos o IPC rompe el aislamiento del contenedor "
                    "y permite inspeccionar tráfico o procesos del nodo anfitrión."
                ),
                evidence=", ".join(f"{flag}: true" for flag in enabled_host_flags),
                remediation=(
                    "Establece hostNetwork: false, hostPID: false y hostIPC: false "
                    "(o elimínalos del manifiesto)."
                ),
            )
        )

    pod_sc = pod_spec.get("securityContext")
    if not isinstance(pod_sc, dict):
        pod_sc = {}

    for section_key, container in _iter_containers(pod_spec):
        container_name = str(container.get("name") or "unnamed-container")
        target = f"{resource_ref} :: {section_key}[{container_name}]"
        container_sc = container.get("securityContext")
        if not isinstance(container_sc, dict):
            container_sc = {}

        # CIS-K-5.2.1: Contenedor privilegiado.
        if container_sc.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="CIS-K-5.2.1",
                    benchmark=BENCHMARK_NAME,
                    section="5.2 Pod Security Standards",
                    severity="CRITICAL",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="Contenedor ejecutándose en modo privileged",
                    description=(
                        f"El contenedor '{container_name}' tiene securityContext.privileged: true, "
                        "otorgándole acceso casi total a los dispositivos y capacidades del kernel "
                        "del nodo (vector directo de container breakout)."
                    ),
                    evidence="securityContext.privileged: true",
                    remediation="Configura securityContext.privileged: false.",
                )
            )

        # CIS-K-5.2.5: allowPrivilegeEscalation debe ser explícitamente false.
        if container_sc.get("allowPrivilegeEscalation") is not False:
            actual_ape = container_sc.get("allowPrivilegeEscalation", "no definido (true por defecto)")
            findings.append(
                Finding(
                    rule_id="CIS-K-5.2.5",
                    benchmark=BENCHMARK_NAME,
                    section="5.2 Pod Security Standards",
                    severity="HIGH",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="allowPrivilegeEscalation no está deshabilitado explícitamente",
                    description=(
                        f"El contenedor '{container_name}' permite escalada de privilegios mediante "
                        "binarios setuid/setgid o capacidades de archivo."
                    ),
                    evidence=f"securityContext.allowPrivilegeEscalation: {actual_ape}",
                    remediation="Define explícitamente securityContext.allowPrivilegeEscalation: false.",
                )
            )

        # CIS-K-5.2.6: runAsNonRoot debe ser true y runAsUser no puede ser 0.
        effective_non_root = (
            container_sc["runAsNonRoot"]
            if "runAsNonRoot" in container_sc
            else pod_sc.get("runAsNonRoot")
        )
        effective_uid = (
            container_sc["runAsUser"]
            if "runAsUser" in container_sc
            else pod_sc.get("runAsUser")
        )
        if effective_uid == 0 or effective_non_root is not True:
            reasons: list[str] = []
            if effective_uid == 0:
                reasons.append("runAsUser: 0")
            if effective_non_root is not True:
                reasons.append(f"runAsNonRoot: {effective_non_root}")
            findings.append(
                Finding(
                    rule_id="CIS-K-5.2.6",
                    benchmark=BENCHMARK_NAME,
                    section="5.2 Pod Security Standards",
                    severity="HIGH",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="Contenedor no exige ejecución sin privilegios de root",
                    description=(
                        f"El contenedor '{container_name}' puede ejecutarse como UID 0 (root), "
                        "incumpliendo CIS 5.2.6 y Pod Security Standards (Restricted)."
                    ),
                    evidence=", ".join(reasons),
                    remediation=(
                        "Configura runAsNonRoot: true y un runAsUser no nulo (> 10000) "
                        "en securityContext."
                    ),
                )
            )

        # CIS-K-5.2.8: Capacidades Linux peligrosas o ausencia de drop: ["ALL"].
        capabilities = container_sc.get("capabilities")
        if not isinstance(capabilities, dict):
            capabilities = {}
        added_caps = capabilities.get("add")
        dropped_caps = capabilities.get("drop")
        added_list = [str(c).upper() for c in added_caps] if isinstance(added_caps, list) else []
        dropped_list = [str(c).upper() for c in dropped_caps] if isinstance(dropped_caps, list) else []

        dangerous_added = sorted({cap for cap in added_list if cap in DANGEROUS_CAPABILITIES})
        drops_all = "ALL" in dropped_list

        if dangerous_added or not drops_all:
            cap_issues: list[str] = []
            if dangerous_added:
                cap_issues.append(f"capacidades peligrosas agregadas: {', '.join(dangerous_added)}")
            if not drops_all:
                cap_issues.append("falta capabilities.drop: ['ALL']")
            findings.append(
                Finding(
                    rule_id="CIS-K-5.2.8",
                    benchmark=BENCHMARK_NAME,
                    section="5.2 Pod Security Standards",
                    severity="HIGH",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="Capacidades Linux excesivas o sin eliminación global (drop ALL)",
                    description=(
                        f"El contenedor '{container_name}' presenta configuración insegura de "
                        f"capacidades del kernel ({'; '.join(cap_issues)}), incrementando el riesgo "
                        "de escape de contenedor."
                    ),
                    evidence="; ".join(cap_issues),
                    remediation=(
                        "Agrega capabilities.drop: ['ALL'] y elimina SYS_ADMIN, NET_ADMIN, ALL "
                        "u otras capacidades innecesarias."
                    ),
                )
            )

        # CIS-K-RFS: Sistema de archivos raíz en solo lectura.
        if container_sc.get("readOnlyRootFilesystem") is not True:
            actual_rfs = container_sc.get("readOnlyRootFilesystem", "no definido (false)")
            findings.append(
                Finding(
                    rule_id="CIS-K-RFS",
                    benchmark=BENCHMARK_NAME,
                    section="5.2 Pod Security Standards",
                    severity="MEDIUM",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="Sistema de archivos raíz modificable (readOnlyRootFilesystem)",
                    description=(
                        f"El contenedor '{container_name}' permite escritura en su root filesystem, "
                        "facilitando la persistencia de malware o alteración de binarios en runtime."
                    ),
                    evidence=f"securityContext.readOnlyRootFilesystem: {actual_rfs}",
                    remediation=(
                        "Establece readOnlyRootFilesystem: true y monta volúmenes emptyDir "
                        "acotados únicamente en rutas temporales necesarias (ej. /tmp)."
                    ),
                )
            )

        # CIS-K-RES: Límites de CPU y memoria ausentes.
        resources = container.get("resources")
        limits = resources.get("limits") if isinstance(resources, dict) else None
        missing_limits: list[str] = []
        if not isinstance(limits, dict) or not limits.get("cpu"):
            missing_limits.append("resources.limits.cpu")
        if not isinstance(limits, dict) or not limits.get("memory"):
            missing_limits.append("resources.limits.memory")

        if missing_limits:
            findings.append(
                Finding(
                    rule_id="CIS-K-RES",
                    benchmark=BENCHMARK_NAME,
                    section="5.2 Resource Governance",
                    severity="MEDIUM",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="Faltan límites de recursos CPU/Memoria (riesgo DoS)",
                    description=(
                        f"El contenedor '{container_name}' carece de cuotas máximas definidas, "
                        "exponiendo el nodo a ataques de denegación de servicio o efecto 'noisy neighbor'."
                    ),
                    evidence=f"Ausentes: {', '.join(missing_limits)}",
                    remediation=(
                        "Define resources.requests y resources.limits para cpu y memory "
                        "(ej. cpu: '500m', memory: '256Mi')."
                    ),
                )
            )

        # CIS-K-IMG: Imagen de contenedor con :latest o sin etiqueta.
        image = str(container.get("image") or "").strip()
        unpinned, reason = is_unpinned_image(image)
        if unpinned:
            findings.append(
                Finding(
                    rule_id="CIS-K-IMG",
                    benchmark=BENCHMARK_NAME,
                    section="5.5 Image Supply Chain",
                    severity="HIGH",
                    asset_type="Kubernetes",
                    file_path=file_path,
                    target=target,
                    title="Imagen de contenedor sin versión fija (:latest o sin etiqueta)",
                    description=(
                        f"La imagen '{image or '<vacía>'}' ({reason}) impide auditar con certeza "
                        "qué artefacto se despliega en producción."
                    ),
                    evidence=f"image: {image or '<vacía>'}",
                    remediation=(
                        "Fija una etiqueta semántica inmutable (ej. pagos-api:2.4.1) "
                        "o un digest criptográfico (@sha256:...)."
                    ),
                )
            )

        # CIS-K-SEC: Secretos en texto plano en env[].value.
        env_entries = container.get("env")
        if isinstance(env_entries, list):
            for env_item in env_entries:
                if not isinstance(env_item, dict):
                    continue
                env_name = str(env_item.get("name") or "").strip()
                env_value = env_item.get("value")
                has_value_from = isinstance(env_item.get("valueFrom"), dict)
                if (
                    env_name
                    and not has_value_from
                    and env_value is not None
                    and str(env_value).strip() != ""
                    and not str(env_value).strip().startswith("$(")
                    and _is_sensitive_env_name(env_name)
                ):
                    findings.append(
                        Finding(
                            rule_id="CIS-K-SEC",
                            benchmark=BENCHMARK_NAME,
                            section="5.4 Secrets Management",
                            severity="CRITICAL",
                            asset_type="Kubernetes",
                            file_path=file_path,
                            target=f"{target} :: env[{env_name}]",
                            title="Secreto en texto plano dentro de env[].value",
                            description=(
                                f"La variable sensible '{env_name}' está definida en texto plano en "
                                "el manifiesto YAML en lugar de referenciar un objeto Kubernetes Secret."
                            ),
                            evidence=(
                                f"env[{env_name}].value=[valor literal redactado, "
                                f"{len(str(env_value))} caracteres] (sin secretKeyRef)"
                            ),
                            remediation=(
                                "Reemplaza 'value' por 'valueFrom.secretKeyRef' o monta secretos "
                                "mediante un gestor externo (CSI Secrets Store / Vault)."
                            ),
                        )
                    )

    return findings


def audit_k8s_content(content: str, file_path: str) -> list[Finding]:
    """Analiza uno o varios documentos YAML de Kubernetes usando yaml.safe_load_all."""
    findings: list[Finding] = []
    documents = list(yaml.safe_load_all(content))

    for idx, doc in enumerate(documents, start=1):
        if not isinstance(doc, dict):
            continue
        kind = str(doc.get("kind") or "")
        if kind not in WORKLOAD_KINDS:
            continue
        metadata = doc.get("metadata")
        resource_name = (
            str(metadata.get("name"))
            if isinstance(metadata, dict) and metadata.get("name")
            else f"documento-{idx}"
        )
        pod_spec = _extract_pod_spec(doc)
        if pod_spec is None:
            continue
        findings.extend(_audit_pod_spec(kind, resource_name, pod_spec, file_path))

    return findings


def audit_k8s_manifest(path: Path, base_dir: Path | None = None) -> AssetReport:
    """Audita un archivo YAML de Kubernetes en disco y devuelve su AssetReport."""
    display_path = str(path.relative_to(base_dir)) if base_dir and path.is_relative_to(base_dir) else str(path)
    display_path = display_path.replace("\\", "/")
    content = path.read_text(encoding="utf-8")
    findings = audit_k8s_content(content, display_path)
    return build_asset_report(
        file_name=path.name,
        file_path=display_path,
        asset_type="Kubernetes",
        module=MODULE_NAME,
        findings=findings,
    )


def discover_k8s_manifests(directory: Path) -> list[Path]:
    """Localiza manifiestos YAML (.yaml / .yml) dentro de un directorio."""
    if not directory.exists():
        return []
    matched = [
        item
        for item in directory.rglob("*")
        if item.is_file() and item.suffix.lower() in {".yaml", ".yml"}
    ]
    return sorted(matched, key=lambda p: p.as_posix().lower())


def audit_k8s_directory(directory: Path, base_dir: Path | None = None) -> list[AssetReport]:
    """Audita todos los manifiestos YAML encontrados dentro de un directorio."""
    return [audit_k8s_manifest(path, base_dir=base_dir) for path in discover_k8s_manifests(directory)]
