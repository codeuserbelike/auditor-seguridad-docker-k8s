"""Modelos de datos y motor de puntuación CIS para Docker y Kubernetes."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 4,
}


@dataclass(frozen=True)
class Finding:
    """Hallazgo individual de seguridad mapeado a un control CIS."""

    rule_id: str
    benchmark: str
    section: str
    severity: str
    asset_type: str
    file_path: str
    target: str
    title: str
    description: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Convierte el hallazgo a un diccionario serializable en JSON."""
        return asdict(self)


@dataclass
class AssetReport:
    """Resultado de auditoría y puntuación para un archivo individual."""

    file_name: str
    file_path: str
    asset_type: str
    module: str
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    status: str = "Hardened"

    def to_dict(self) -> dict[str, Any]:
        """Convierte el reporte del activo a un diccionario serializable."""
        severity_counts = count_by_severity(self.findings)
        return {
            "file_name": self.file_name,
            "file_path": self.file_path,
            "asset_type": self.asset_type,
            "module": self.module,
            "total_findings": len(self.findings),
            "severity_counts": severity_counts,
            "score": self.score,
            "grade": self.grade,
            "status": self.status,
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass
class AuditReport:
    """Resumen consolidado de toda la auditoría de contenedores y Kubernetes."""

    generated_at: str
    assets: list[AssetReport]
    global_score: int
    global_grade: str
    total_findings: int
    severity_counts: dict[str, int]
    rule_counts: dict[str, int]
    ci_gate_status: str

    @property
    def all_findings(self) -> list[Finding]:
        """Retorna la lista plana de hallazgos ordenados por severidad."""
        rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
        items = [f for asset in self.assets for f in asset.findings]
        return sorted(items, key=lambda f: (rank.get(f.severity, 99), f.rule_id, f.file_path))

    def to_dict(self) -> dict[str, Any]:
        """Convierte el reporte global a estructura JSON limpia."""
        return {
            "generated_at": self.generated_at,
            "summary": {
                "global_score": self.global_score,
                "global_grade": self.global_grade,
                "assets_audited": len(self.assets),
                "assets_hardened": sum(1 for a in self.assets if not a.findings),
                "assets_with_findings": sum(1 for a in self.assets if a.findings),
                "total_findings": self.total_findings,
                "severity_counts": self.severity_counts,
                "rule_counts": self.rule_counts,
                "ci_gate_status": self.ci_gate_status,
            },
            "assets": [asset.to_dict() for asset in self.assets],
        }


def score_to_grade(score: int) -> str:
    """Convierte un puntaje numérico 0-100 en calificación de letra A-F."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def calculate_asset_score(findings: list[Finding]) -> tuple[int, str]:
    """Calcula puntaje (0-100) y nota (A-F) para un activo según sus hallazgos."""
    penalty = sum(SEVERITY_WEIGHTS.get(item.severity, 0) for item in findings)
    score = max(0, 100 - penalty)
    return score, score_to_grade(score)


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    """Cuenta hallazgos manteniendo el orden estándar CRITICAL -> LOW."""
    counter = Counter(item.severity for item in findings)
    return {severity: counter.get(severity, 0) for severity in SEVERITY_ORDER}


def build_asset_report(
    file_name: str,
    file_path: str,
    asset_type: str,
    module: str,
    findings: list[Finding],
) -> AssetReport:
    """Construye un AssetReport con puntaje, nota y estado calculados."""
    score, grade = calculate_asset_score(findings)
    if not findings:
        status = "Hardened (Referencia)"
    elif any(f.severity == "CRITICAL" for f in findings):
        status = "Vulnerable (Crítico)"
    else:
        status = "Con hallazgos"
    return AssetReport(
        file_name=file_name,
        file_path=file_path,
        asset_type=asset_type,
        module=module,
        findings=findings,
        score=score,
        grade=grade,
        status=status,
    )


def build_audit_report(assets: list[AssetReport], generated_at: str) -> AuditReport:
    """Agrega los reportes individuales en un resumen ejecutivo global."""
    all_items = [f for asset in assets for f in asset.findings]
    severity_counts = count_by_severity(all_items)
    rule_counter = Counter(f.rule_id for f in all_items)
    sorted_rules = dict(sorted(rule_counter.items(), key=lambda kv: (-kv[1], kv[0])))

    if assets:
        global_score = round(sum(asset.score for asset in assets) / len(assets))
    else:
        global_score = 100
    global_grade = score_to_grade(global_score)
    ci_gate_status = "BLOQUEADO" if severity_counts["CRITICAL"] > 0 else "APROBADO"

    return AuditReport(
        generated_at=generated_at,
        assets=assets,
        global_score=global_score,
        global_grade=global_grade,
        total_findings=len(all_items),
        severity_counts=severity_counts,
        rule_counts=sorted_rules,
        ci_gate_status=ci_gate_status,
    )
