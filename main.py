"""CLI principal del Auditor de Seguridad para Dockerfiles y Manifiestos Kubernetes.

Ejecución por defecto:
    python main.py
Con compuerta DevSecOps CI Gate:
    python main.py --fail-on-critical
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from src.charts import generate_all_charts
from src.dockerfile_auditor import audit_docker_directory
from src.html_report import write_html_report
from src.k8s_auditor import audit_k8s_directory
from src.models import AuditReport, build_audit_report

PROJECT_ROOT = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    """Configura los argumentos CLI de la herramienta."""
    parser = argparse.ArgumentParser(
        description=(
            "Auditor offline de seguridad para Dockerfiles (CIS Docker v1.6) y "
            "manifiestos Kubernetes YAML (CIS Kubernetes v1.8 & Pod Security Standards)."
        )
    )
    parser.add_argument(
        "--docker-dir",
        type=Path,
        default=PROJECT_ROOT / "samples" / "docker",
        help="Directorio que contiene Dockerfiles a auditar (default: samples/docker).",
    )
    parser.add_argument(
        "--k8s-dir",
        type=Path,
        default=PROJECT_ROOT / "samples" / "k8s",
        help="Directorio que contiene manifiestos YAML Kubernetes (default: samples/k8s).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=PROJECT_ROOT / "reports" / "resumen_docker_k8s.json",
        help="Ruta de salida para el resumen JSON.",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=PROJECT_ROOT / "output" / "reporte_docker_k8s.html",
        help="Ruta de salida para el reporte HTML en modo oscuro.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=PROJECT_ROOT / "docs" / "img",
        help="Directorio de salida para los 3 gráficos PNG.",
    )
    parser.add_argument(
        "--no-charts",
        action="store_true",
        help="Omite la regeneración de los gráficos PNG.",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Devuelve código de salida 1 si existen hallazgos CRITICAL (CI Gate).",
    )
    return parser


def run_audit(
    docker_dir: Path,
    k8s_dir: Path,
    json_out: Path | None = None,
    html_out: Path | None = None,
    charts_dir: Path | None = None,
    generate_charts: bool = True,
) -> AuditReport:
    """Ejecuta la auditoría completa y exporta JSON, HTML y gráficos."""
    docker_assets = audit_docker_directory(docker_dir, base_dir=PROJECT_ROOT)
    k8s_assets = audit_k8s_directory(k8s_dir, base_dir=PROJECT_ROOT)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    report = build_audit_report(docker_assets + k8s_assets, generated_at=timestamp)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    if html_out is not None:
        write_html_report(report, html_out)

    if generate_charts and charts_dir is not None:
        generate_all_charts(report, charts_dir)

    return report


def _print_console_summary(report: AuditReport) -> None:
    """Imprime un resumen claro en consola para uso local y logs de CI/CD."""
    sev = report.severity_counts
    print("=" * 72)
    print(" AUDITOR DE SEGURIDAD DOCKER & KUBERNETES (CIS BENCHMARKS v1.6 / v1.8)")
    print("=" * 72)
    print(f" Puntaje Global : {report.global_score}/100 (Nota {report.global_grade})")
    print(f" Activos        : {len(report.assets)} auditados")
    print(
        f" Hallazgos      : {report.total_findings} "
        f"(CRITICAL={sev['CRITICAL']}, HIGH={sev['HIGH']}, "
        f"MEDIUM={sev['MEDIUM']}, LOW={sev['LOW']})"
    )
    print(f" CI Gate        : {report.ci_gate_status}")
    print("-" * 72)
    for asset in report.assets:
        print(
            f"  - {asset.file_name:<30} | {asset.asset_type:<10} | "
            f"Puntaje: {asset.score:>3}/100 ({asset.grade}) | Hallazgos: {len(asset.findings)}"
        )
    print("=" * 72)


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada CLI; devuelve 1 con --fail-on-critical si hay hallazgos CRITICAL."""
    args = build_parser().parse_args(argv)
    report = run_audit(
        docker_dir=args.docker_dir,
        k8s_dir=args.k8s_dir,
        json_out=args.json_out,
        html_out=args.html_out,
        charts_dir=args.charts_dir,
        generate_charts=not args.no_charts,
    )
    _print_console_summary(report)

    if args.fail_on_critical and report.severity_counts["CRITICAL"] > 0:
        print(
            f"[CI GATE] Bloqueado: se detectaron {report.severity_counts['CRITICAL']} "
            "hallazgos CRITICAL.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
