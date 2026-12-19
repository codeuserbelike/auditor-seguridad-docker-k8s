"""Módulo 1: Auditor de Seguridad para Dockerfiles (CIS Docker Benchmark v1.6).

Analiza archivos Dockerfile de forma 100% offline, contemplando construcciones
multi-etapa (multi-stage builds) y continuaciones de línea con barra invertida.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from src.models import AssetReport, Finding, build_asset_report

BENCHMARK_NAME = "CIS Docker Benchmark v1.6"
MODULE_NAME = "Dockerfile Security Auditor"

SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "PASSWD",
    "PASSWORD",
    "SECRET",
    "API_KEY",
    "APIKEY",
    "TOKEN",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH_KEY",
    "DB_PASS",
    "CREDENTIAL",
    "CLIENT_SECRET",
)

REMOTE_URL_RE = re.compile(r"^(https?|ftp)://", re.IGNORECASE)
PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:/\S+/)?(?:ba|da|z|k|a)?sh\b",
    re.IGNORECASE,
)
SUDO_USAGE_RE = re.compile(r"(?:^|[;&|]\s*|\s)sudo(?:\s|$)", re.IGNORECASE)
CHMOD_777_RE = re.compile(
    r"\bchmod\b[^;&|\n]*(?:\b0?777\b|\ba\+rwx\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DockerfileInstruction:
    """Instrucción lógica de un Dockerfile tras resolver continuaciones de línea."""

    line_number: int
    command: str
    arguments: str
    raw: str


def is_unpinned_image(image_ref: str) -> tuple[bool, str]:
    """Verifica si una referencia de imagen usa ':latest' o carece de etiqueta/digest.

    Soporta registros con puerto (ej. 'registry.local:5000/app:1.2.0') y digests
    inmutables ('@sha256:...').
    """
    cleaned = image_ref.strip().strip('"').strip("'")
    if not cleaned:
        return True, "imagen vacía"
    if "@" in cleaned:
        _, digest = cleaned.split("@", 1)
        if digest.strip():
            return False, ""
        return True, "digest vacío"

    last_segment = cleaned.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True, "sin etiqueta explícita (implícitamente :latest)"

    tag = last_segment.rsplit(":", 1)[-1].strip()
    if not tag or tag.lower() == "latest":
        return True, "etiqueta mutable ':latest'"
    return False, ""


def parse_dockerfile(content: str) -> list[DockerfileInstruction]:
    """Convierte el texto de un Dockerfile en instrucciones lógicas con número de línea."""
    instructions: list[DockerfileInstruction] = []
    buffer: list[str] = []
    start_line = 0

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = line_no
        else:
            # En Dockerfiles, las líneas de comentario dentro de una continuación se ignoran.
            if stripped.startswith("#"):
                continue

        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].rstrip())
            continue

        buffer.append(stripped)
        full_line = " ".join(part for part in buffer if part).strip()
        buffer = []

        if not full_line:
            continue

        parts = full_line.split(None, 1)
        cmd = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""
        instructions.append(
            DockerfileInstruction(
                line_number=start_line,
                command=cmd,
                arguments=args,
                raw=full_line,
            )
        )

    if buffer:
        full_line = " ".join(part for part in buffer if part).strip()
        if full_line:
            parts = full_line.split(None, 1)
            cmd = parts[0].upper()
            args = parts[1].strip() if len(parts) > 1 else ""
            instructions.append(
                DockerfileInstruction(
                    line_number=start_line,
                    command=cmd,
                    arguments=args,
                    raw=full_line,
                )
            )

    return instructions


def _parse_from_instruction(arguments: str) -> tuple[str, str | None]:
    """Extrae la imagen base y el alias opcional 'AS <etapa>' de una instrucción FROM."""
    tokens = arguments.split()
    filtered = [tok for tok in tokens if not tok.startswith("--")]
    if not filtered:
        return "", None
    image = filtered[0]
    alias: str | None = None
    if len(filtered) >= 3 and filtered[1].upper() == "AS":
        alias = filtered[2].lower()
    return image, alias


def _is_sensitive_key(key_name: str) -> bool:
    """Determina si el nombre de una variable ENV/ARG corresponde a una credencial."""
    normalized = key_name.upper()
    return any(marker in normalized for marker in SENSITIVE_KEY_MARKERS)


def _extract_env_or_arg_pairs(command: str, arguments: str) -> list[tuple[str, str]]:
    """Extrae pares (clave, valor) de instrucciones ENV o ARG con valores literales."""
    if not arguments:
        return []

    if command == "ARG":
        if "=" not in arguments:
            return []
        key, value = arguments.split("=", 1)
        return [(key.strip(), value.strip().strip('"').strip("'"))]

    # ENV soporta formato moderno (KEY=VAL KEY2=VAL2) y formato heredado (KEY VAL).
    try:
        tokens = shlex.split(arguments)
    except ValueError:
        tokens = arguments.split()

    if not tokens:
        return []

    if "=" in tokens[0]:
        pairs: list[tuple[str, str]] = []
        for token in tokens:
            if "=" in token:
                key, value = token.split("=", 1)
                pairs.append((key.strip(), value.strip()))
        return pairs

    if len(tokens) >= 2:
        key = tokens[0].strip()
        value = " ".join(tokens[1:]).strip()
        return [(key, value)]

    return []


def _is_literal_credential_value(value: str) -> bool:
    """Evita falsos positivos con valores vacíos o referencias a variables ($VAR)."""
    cleaned = value.strip()
    if not cleaned:
        return False
    if cleaned.startswith("$"):
        return False
    return True


def _check_from_instruction(
    instr: DockerfileInstruction,
    file_path: str,
    stage_aliases: set[str],
) -> Finding | None:
    """Evalúa CIS-D-4.7: imagen base sin etiqueta o con ':latest'."""
    image, alias = _parse_from_instruction(instr.arguments)
    if alias:
        stage_aliases.add(alias)

    image_lower = image.lower()
    if not image_lower or image_lower == "scratch" or image_lower in stage_aliases:
        return None

    unpinned, reason = is_unpinned_image(image)
    if not unpinned:
        return None

    return Finding(
        rule_id="CIS-D-4.7",
        benchmark=BENCHMARK_NAME,
        section="4. Container Images",
        severity="HIGH",
        asset_type="Dockerfile",
        file_path=file_path,
        target=f"Línea {instr.line_number} (FROM)",
        title="Imagen base sin versión fija (:latest o sin etiqueta)",
        description=(
            f"La instrucción FROM usa '{image}' ({reason}). Las etiquetas mutables impiden "
            "builds reproducibles y pueden introducir vulnerabilidades silenciosamente."
        ),
        evidence=f"Línea {instr.line_number}: FROM {image}",
        remediation=(
            "Fija una versión específica o un digest SHA-256 inmutable "
            "(por ejemplo, FROM python:3.14.3-slim o FROM imagen@sha256:...)."
        ),
    )


def _check_add_instruction(instr: DockerfileInstruction, file_path: str) -> Finding:
    """Evalúa CIS-D-4.9: uso de ADD en lugar de COPY."""
    try:
        tokens = shlex.split(instr.arguments)
    except ValueError:
        tokens = instr.arguments.split()
    non_flag_tokens = [tok for tok in tokens if not tok.startswith("--")]
    sources = non_flag_tokens[:-1] if len(non_flag_tokens) >= 2 else non_flag_tokens

    uses_remote = any(REMOTE_URL_RE.match(src) for src in sources)
    if uses_remote:
        detail = (
            "ADD descarga archivos desde una URL remota sin verificación criptográfica "
            "de integridad y puede descomprimir archivos automáticamente."
        )
    else:
        detail = (
            "ADD descomprime archivos comprimidos automáticamente (riesgo de Zip Slip) "
            "y es menos transparente que COPY para archivos locales."
        )

    return Finding(
        rule_id="CIS-D-4.9",
        benchmark=BENCHMARK_NAME,
        section="4. Container Images",
        severity="MEDIUM",
        asset_type="Dockerfile",
        file_path=file_path,
        target=f"Línea {instr.line_number} (ADD)",
        title="Uso de instrucción ADD en lugar de COPY",
        description=detail,
        evidence=f"Línea {instr.line_number}: {instr.raw}",
        remediation=(
            "Reemplaza ADD por COPY para archivos locales. Para artefactos remotos, "
            "usa RUN con verificación de checksum SHA-256 en una etapa de build."
        ),
    )


def _check_credentials_in_env_arg(instr: DockerfileInstruction, file_path: str) -> list[Finding]:
    """Evalúa CIS-D-4.10: secretos o credenciales quemadas en ENV o ARG."""
    findings: list[Finding] = []
    for key, value in _extract_env_or_arg_pairs(instr.command, instr.arguments):
        if _is_sensitive_key(key) and _is_literal_credential_value(value):
            findings.append(
                Finding(
                    rule_id="CIS-D-4.10",
                    benchmark=BENCHMARK_NAME,
                    section="4. Container Images",
                    severity="CRITICAL",
                    asset_type="Dockerfile",
                    file_path=file_path,
                    target=f"Línea {instr.line_number} ({instr.command} {key})",
                    title="Credencial o secreto quemado en ENV/ARG",
                    description=(
                        f"La variable sensible '{key}' contiene un valor literal en el Dockerfile. "
                        "Tanto ENV como ARG quedan persistidos en el historial de capas de la imagen "
                        "(visibles mediante 'docker history' o 'docker inspect')."
                    ),
                    evidence=(
                        f"Línea {instr.line_number}: {instr.command} {key}="
                        f"[valor literal redactado, {len(value)} caracteres]"
                    ),
                    remediation=(
                        "Inyecta secretos únicamente en tiempo de ejecución (Kubernetes Secrets, "
                        "Vault) o mediante BuildKit '--mount=type=secret' durante la compilación."
                    ),
                )
            )
    return findings


def _check_run_instruction(instr: DockerfileInstruction, file_path: str) -> list[Finding]:
    """Evalúa CIS-D-RUN: patrones peligrosos en instrucciones RUN."""
    matched_patterns: list[str] = []
    if PIPE_TO_SHELL_RE.search(instr.arguments):
        matched_patterns.append("descarga y ejecución directa por tubería (curl/wget | sh/bash)")
    if SUDO_USAGE_RE.search(instr.arguments):
        matched_patterns.append("uso de 'sudo' dentro del build del contenedor")
    if CHMOD_777_RE.search(instr.arguments):
        matched_patterns.append("permisos inseguros 'chmod 777 / a+rwx'")

    if not matched_patterns:
        return []

    return [
        Finding(
            rule_id="CIS-D-RUN",
            benchmark=BENCHMARK_NAME,
            section="4. Container Images",
            severity="HIGH",
            asset_type="Dockerfile",
            file_path=file_path,
            target=f"Línea {instr.line_number} (RUN)",
            title="Patrón inseguro en instrucción RUN",
            description=(
                "Se detectaron prácticas de alto riesgo en RUN: "
                + "; ".join(matched_patterns)
                + ". Esto amplía la superficie de ataque en la cadena de suministro y permisos."
            ),
            evidence=f"Línea {instr.line_number}: {instr.raw}",
            remediation=(
                "Descarga artefactos verificando firma/checksum antes de ejecutarlos, "
                "evita instalar o invocar 'sudo' y asigna permisos mínimos (ej. 0750/0640)."
            ),
        )
    ]


def audit_dockerfile_content(content: str, file_path: str) -> list[Finding]:
    """Audita el contenido de un Dockerfile y devuelve la lista de hallazgos CIS."""
    instructions = parse_dockerfile(content)
    findings: list[Finding] = []
    stage_aliases: set[str] = set()

    # Identifica el índice del último FROM para validar USER y HEALTHCHECK en la etapa final.
    last_from_idx = -1
    for idx, instr in enumerate(instructions):
        if instr.command == "FROM":
            last_from_idx = idx

    for instr in instructions:
        if instr.command == "FROM":
            finding = _check_from_instruction(instr, file_path, stage_aliases)
            if finding is not None:
                findings.append(finding)
        elif instr.command == "ADD":
            findings.append(_check_add_instruction(instr, file_path))
        elif instr.command in {"ENV", "ARG"}:
            findings.extend(_check_credentials_in_env_arg(instr, file_path))
        elif instr.command == "RUN":
            findings.extend(_check_run_instruction(instr, file_path))

    final_stage = instructions[last_from_idx + 1 :] if last_from_idx >= 0 else instructions

    # CIS-D-4.1: Verifica el último USER en la etapa final.
    user_instructions = [i for i in final_stage if i.command == "USER"]
    if not user_instructions:
        findings.append(
            Finding(
                rule_id="CIS-D-4.1",
                benchmark=BENCHMARK_NAME,
                section="4. Container Images",
                severity="CRITICAL",
                asset_type="Dockerfile",
                file_path=file_path,
                target="Etapa final (USER ausente)",
                title="Ausencia de usuario no privilegiado (USER)",
                description=(
                    "El Dockerfile no define una instrucción USER en la etapa final. "
                    "Por defecto, el proceso principal del contenedor se ejecutará como UID 0 (root)."
                ),
                evidence="No se encontró instrucción USER en la etapa final del contenedor.",
                remediation=(
                    "Crea un usuario dedicado sin privilegios (groupadd/useradd) y agrega "
                    "USER <uid>:<gid> (ej. USER 10001:10001) antes de ENTRYPOINT/CMD."
                ),
            )
        )
    else:
        last_user = user_instructions[-1]
        principal = last_user.arguments.split(":", 1)[0].strip().lower()
        if principal in {"root", "0", ""}:
            findings.append(
                Finding(
                    rule_id="CIS-D-4.1",
                    benchmark=BENCHMARK_NAME,
                    section="4. Container Images",
                    severity="CRITICAL",
                    asset_type="Dockerfile",
                    file_path=file_path,
                    target=f"Línea {last_user.line_number} (USER)",
                    title="Contenedor configurado para ejecutarse como root",
                    description=(
                        "La última instrucción USER de la etapa final establece explícitamente "
                        "'root' o UID 0, facilitando escalada de privilegios en caso de compromiso."
                    ),
                    evidence=f"Línea {last_user.line_number}: {last_user.raw}",
                    remediation=(
                        "Cambia la instrucción USER final a un usuario sin privilegios "
                        "(por ejemplo, USER 10001:10001 o USER appuser)."
                    ),
                )
            )

    # CIS-D-4.6: Verifica presencia de HEALTHCHECK efectivo en la etapa final.
    healthchecks = [i for i in final_stage if i.command == "HEALTHCHECK"]
    has_active_healthcheck = bool(
        healthchecks and healthchecks[-1].arguments.strip().upper() != "NONE"
    )
    if not has_active_healthcheck:
        findings.append(
            Finding(
                rule_id="CIS-D-4.6",
                benchmark=BENCHMARK_NAME,
                section="4. Container Images",
                severity="LOW",
                asset_type="Dockerfile",
                file_path=file_path,
                target="Etapa final (HEALTHCHECK)",
                title="Falta instrucción HEALTHCHECK en el contenedor",
                description=(
                    "No se definió una sonda HEALTHCHECK activa. Sin comprobación de salud, "
                    "el motor de contenedores no detecta procesos colgados o degradados."
                ),
                evidence="Ausencia de instrucción HEALTHCHECK activa en la etapa final.",
                remediation=(
                    "Agrega una instrucción HEALTHCHECK ligera contra el endpoint de salud "
                    "local (ej. HEALTHCHECK --interval=30s CMD ...)."
                ),
            )
        )

    return findings


def audit_dockerfile(path: Path, base_dir: Path | None = None) -> AssetReport:
    """Audita un archivo Dockerfile en disco y devuelve su AssetReport."""
    display_path = str(path.relative_to(base_dir)) if base_dir and path.is_relative_to(base_dir) else str(path)
    display_path = display_path.replace("\\", "/")
    content = path.read_text(encoding="utf-8")
    findings = audit_dockerfile_content(content, display_path)
    return build_asset_report(
        file_name=path.name,
        file_path=display_path,
        asset_type="Dockerfile",
        module=MODULE_NAME,
        findings=findings,
    )


def discover_dockerfiles(directory: Path) -> list[Path]:
    """Localiza archivos Dockerfile en un directorio de forma determinista."""
    if not directory.exists():
        return []
    matched = [
        item
        for item in directory.rglob("*")
        if item.is_file()
        and (
            item.name.lower().startswith("dockerfile")
            or item.name.lower().endswith(".dockerfile")
        )
    ]
    return sorted(matched, key=lambda p: p.as_posix().lower())


def audit_docker_directory(directory: Path, base_dir: Path | None = None) -> list[AssetReport]:
    """Audita todos los Dockerfiles encontrados dentro de un directorio."""
    return [audit_dockerfile(path, base_dir=base_dir) for path in discover_dockerfiles(directory)]
