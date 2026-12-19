"""Suite de 6 pruebas unitarias (pytest) para el auditor Docker & Kubernetes."""

from __future__ import annotations

import shutil
from pathlib import Path

import main as cli_main
from src.dockerfile_auditor import audit_dockerfile, audit_dockerfile_content
from src.html_report import render_html_report
from src.k8s_auditor import audit_k8s_manifest
from src.models import Finding, build_asset_report, build_audit_report

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DOCKER = PROJECT_ROOT / "samples" / "docker"
SAMPLES_K8S = PROJECT_ROOT / "samples" / "k8s"


def test_vulnerable_dockerfile_triggers_critical_and_high_findings() -> None:
    """El Dockerfile vulnerable debe disparar controles CRITICAL, HIGH, MEDIUM y LOW."""
    asset = audit_dockerfile(SAMPLES_DOCKER / "Dockerfile.vulnerable", base_dir=PROJECT_ROOT)
    rule_ids = {f.rule_id for f in asset.findings}
    severities = {f.severity for f in asset.findings}

    assert {"CIS-D-4.1", "CIS-D-4.7", "CIS-D-4.9", "CIS-D-4.10", "CIS-D-4.6", "CIS-D-RUN"} <= rule_ids
    assert "CRITICAL" in severities
    assert "HIGH" in severities
    assert asset.grade == "F"
    assert asset.score < 60

    # También valida que la omisión total de USER dispara CIS-D-4.1.
    no_user_findings = audit_dockerfile_content(
        "FROM python:3.14.3-slim\nWORKDIR /app\nCMD [\"python\", \"app.py\"]\n",
        "Dockerfile.missing_user",
    )
    assert any(f.rule_id == "CIS-D-4.1" and f.severity == "CRITICAL" for f in no_user_findings)


def test_hardened_dockerfile_yields_zero_findings() -> None:
    """El Dockerfile hardened multi-stage y non-root debe obtener 0 hallazgos (100/100 A)."""
    asset = audit_dockerfile(SAMPLES_DOCKER / "Dockerfile.hardened", base_dir=PROJECT_ROOT)

    assert asset.findings == []
    assert asset.score == 100
    assert asset.grade == "A"


def test_vulnerable_k8s_deployment_triggers_expected_findings() -> None:
    """El Deployment K8s vulnerable debe detectar privileged, hostNetwork, capabilities, limits y secretos."""
    asset = audit_k8s_manifest(SAMPLES_K8S / "deployment_vulnerable.yaml", base_dir=PROJECT_ROOT)
    rule_ids = {f.rule_id for f in asset.findings}

    expected_rules = {
        "CIS-K-5.2.1",  # privileged: true
        "CIS-K-5.2.4",  # hostNetwork / hostPID
        "CIS-K-5.2.5",  # allowPrivilegeEscalation
        "CIS-K-5.2.6",  # runAsNonRoot / UID 0
        "CIS-K-5.2.8",  # capabilities SYS_ADMIN/NET_ADMIN + sin drop ALL
        "CIS-K-RFS",    # readOnlyRootFilesystem
        "CIS-K-RES",    # resources.limits CPU/memory
        "CIS-K-IMG",    # image :latest
        "CIS-K-SEC",    # secretos en texto plano
    }
    assert expected_rules <= rule_ids
    assert any(f.rule_id == "CIS-K-5.2.4" and "hostNetwork" in f.evidence for f in asset.findings)
    assert any(f.rule_id == "CIS-K-5.2.8" and "SYS_ADMIN" in f.evidence for f in asset.findings)
    assert asset.score == 0
    assert asset.grade == "F"


def test_hardened_k8s_deployment_yields_zero_findings() -> None:
    """El Deployment K8s hardened (PSS Restricted) debe obtener 0 hallazgos (100/100 A)."""
    asset = audit_k8s_manifest(SAMPLES_K8S / "deployment_hardened.yaml", base_dir=PROJECT_ROOT)

    assert asset.findings == []
    assert asset.score == 100
    assert asset.grade == "A"


def test_html_report_escapes_xss_payloads() -> None:
    """El reporte HTML debe escapar estrictamente payloads XSS en cualquier campo dinámico."""
    xss_script = '<script>alert("xss")</script>'
    xss_img = '<img src=x onerror=alert(1)>'

    malicious_finding = Finding(
        rule_id="CIS-K-SEC",
        benchmark="CIS Kubernetes Benchmark v1.8",
        section="5.4 Secrets",
        severity="CRITICAL",
        asset_type="Kubernetes",
        file_path=f"samples/k8s/{xss_script}.yaml",
        target=f"Deployment/{xss_img}",
        title=f"Hallazgo con payload {xss_script}",
        description=f"Descripción maliciosa {xss_img}",
        evidence=f"env[SECRET]={xss_script}",
        remediation="Usar secretKeyRef",
    )
    asset = build_asset_report(
        file_name=f"{xss_script}.yaml",
        file_path=f"samples/k8s/{xss_script}.yaml",
        asset_type="Kubernetes",
        module="Kubernetes YAML Auditor",
        findings=[malicious_finding],
    )
    report = build_audit_report([asset], generated_at="2026-01-01 00:00:00 UTC")
    rendered = render_html_report(report)

    assert xss_script not in rendered
    assert xss_img not in rendered
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered


def test_cli_fail_on_critical_exit_codes(tmp_path: Path) -> None:
    """La bandera --fail-on-critical devuelve 1 ante críticos y 0 con activos hardened."""
    json_out = tmp_path / "resumen.json"
    html_out = tmp_path / "reporte.html"

    # 1. Con hallazgos CRITICAL y --fail-on-critical -> código de salida 1 (bloquea CI).
    exit_fail = cli_main.main(
        [
            "--docker-dir",
            str(SAMPLES_DOCKER),
            "--k8s-dir",
            str(SAMPLES_K8S),
            "--json-out",
            str(json_out),
            "--html-out",
            str(html_out),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_fail == 1
    assert json_out.exists()
    assert html_out.exists()

    # 2. Solo activos hardened y --fail-on-critical -> código de salida 0 (aprobado).
    clean_docker_dir = tmp_path / "clean_docker"
    clean_k8s_dir = tmp_path / "clean_k8s"
    clean_docker_dir.mkdir()
    clean_k8s_dir.mkdir()
    shutil.copy2(SAMPLES_DOCKER / "Dockerfile.hardened", clean_docker_dir / "Dockerfile.hardened")
    shutil.copy2(SAMPLES_K8S / "deployment_hardened.yaml", clean_k8s_dir / "deployment_hardened.yaml")

    exit_pass = cli_main.main(
        [
            "--docker-dir",
            str(clean_docker_dir),
            "--k8s-dir",
            str(clean_k8s_dir),
            "--json-out",
            str(tmp_path / "clean.json"),
            "--html-out",
            str(tmp_path / "clean.html"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_pass == 0
