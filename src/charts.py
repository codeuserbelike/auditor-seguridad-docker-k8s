"""Generador de visualizaciones ejecutivas (modo oscuro) para Docker & Kubernetes CIS."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

from src.models import SEVERITY_ORDER, AuditReport

BG_FIGURE = "#0f172a"
BG_AXES = "#1e293b"
GRID_COLOR = "#334155"
TEXT_PRIMARY = "#f8fafc"
TEXT_MUTED = "#94a3b8"

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
}

RULE_SHORT_LABELS: dict[str, str] = {
    "CIS-D-4.1": "CIS-D-4.1 · Usuario root / sin USER",
    "CIS-D-4.6": "CIS-D-4.6 · Sin HEALTHCHECK",
    "CIS-D-4.7": "CIS-D-4.7 · Imagen :latest / sin tag",
    "CIS-D-4.9": "CIS-D-4.9 · Uso de ADD en vez de COPY",
    "CIS-D-4.10": "CIS-D-4.10 · Secretos en ENV / ARG",
    "CIS-D-RUN": "CIS-D-RUN · Pipe-to-shell / sudo / 777",
    "CIS-K-5.2.1": "CIS-K-5.2.1 · Contenedor privileged",
    "CIS-K-5.2.4": "CIS-K-5.2.4 · hostNetwork / hostPID",
    "CIS-K-5.2.5": "CIS-K-5.2.5 · allowPrivilegeEscalation",
    "CIS-K-5.2.6": "CIS-K-5.2.6 · runAsNonRoot / UID 0",
    "CIS-K-5.2.8": "CIS-K-5.2.8 · Capabilities / sin drop ALL",
    "CIS-K-RFS": "CIS-K-RFS · Root filesystem escribible",
    "CIS-K-RES": "CIS-K-RES · Sin limits CPU / Memoria",
    "CIS-K-IMG": "CIS-K-IMG · Imagen K8s :latest / sin tag",
    "CIS-K-SEC": "CIS-K-SEC · Secretos en texto plano env",
}


def _style_dark_axes(ax: plt.Axes) -> None:
    """Aplica estilo uniforme de modo oscuro a un eje de Matplotlib."""
    ax.set_facecolor(BG_AXES)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.tick_params(colors=TEXT_PRIMARY, labelsize=10)


def _generate_severity_chart(report: AuditReport, out_path: Path) -> None:
    """Gráfico 1: Distribución de hallazgos por severidad (Docker vs Kubernetes)."""
    findings = report.all_findings
    docker_counts = Counter(f.severity for f in findings if f.asset_type == "Dockerfile")
    k8s_counts = Counter(f.severity for f in findings if f.asset_type == "Kubernetes")

    severities = list(SEVERITY_ORDER)
    totals = [report.severity_counts.get(sev, 0) for sev in severities]
    colors = [SEVERITY_COLORS[sev] for sev in severities]
    grand_total = sum(totals)

    fig, ax = plt.subplots(figsize=(9.5, 5.4), dpi=160)
    fig.patch.set_facecolor(BG_FIGURE)
    _style_dark_axes(ax)

    bars = ax.bar(severities, totals, color=colors, width=0.56, edgecolor="#0f172a", linewidth=1.2)
    ax.yaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
    ax.set_axisbelow(True)

    max_val = max(totals) if totals else 1
    ax.set_ylim(0, max(max_val * 1.32, 2))
    ax.set_ylabel("Número de Hallazgos", color=TEXT_PRIMARY, fontsize=11, fontweight="bold")
    ax.set_xlabel("Nivel de Severidad", color=TEXT_PRIMARY, fontsize=11, fontweight="bold")

    fig.suptitle(
        "Distribución de Hallazgos por Severidad — Docker & Kubernetes",
        color=TEXT_PRIMARY,
        fontsize=13.5,
        fontweight="bold",
        y=0.96,
    )
    ax.set_title(
        (
            f"Total: {grand_total} hallazgos  |  Puntaje Global: {report.global_score}/100 "
            f"(Nota {report.global_grade})  |  CI Gate: {report.ci_gate_status}"
        ),
        color=TEXT_MUTED,
        fontsize=9.8,
        pad=12,
    )

    for bar, sev, val in zip(bars, severities, totals):
        pct = (val / grand_total * 100.0) if grand_total else 0.0
        d_cnt = docker_counts.get(sev, 0)
        k_cnt = k8s_counts.get(sev, 0)
        label = f"{val} ({pct:.0f}%)\nD:{d_cnt} | K8s:{k_cnt}"
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + max(max_val * 0.03, 0.12),
            label,
            ha="center",
            va="bottom",
            color=TEXT_PRIMARY,
            fontsize=9.2,
            fontweight="bold",
        )

    fig.tight_layout(rect=(0, 0, 1, 0.91))
    fig.savefig(out_path, dpi=160, facecolor=BG_FIGURE)
    plt.close(fig)


def _generate_controls_chart(report: AuditReport, out_path: Path) -> None:
    """Gráfico 2: Mapeo de hallazgos por control CIS Docker v1.6 y CIS K8s v1.8."""
    findings = report.all_findings
    rule_counts = Counter(f.rule_id for f in findings)
    rule_severity: dict[str, str] = {}
    for item in findings:
        rule_severity.setdefault(item.rule_id, item.severity)

    sev_rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    ordered_rules = sorted(
        rule_counts.keys(),
        key=lambda rid: (sev_rank.get(rule_severity.get(rid, "LOW"), 99), -rule_counts[rid], rid),
    )

    fig_height = max(6.2, 0.44 * max(len(ordered_rules), 1) + 2.2)
    fig, ax = plt.subplots(figsize=(11.2, fig_height), dpi=160)
    fig.patch.set_facecolor(BG_FIGURE)
    _style_dark_axes(ax)

    if not ordered_rules:
        ax.text(
            0.5,
            0.5,
            "Sin hallazgos CIS detectados (100% cumplimiento)",
            ha="center",
            va="center",
            color="#22c55e",
            fontsize=13,
            fontweight="bold",
            transform=ax.transAxes,
        )
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        labels = [RULE_SHORT_LABELS.get(rid, rid) for rid in ordered_rules][::-1]
        counts = [rule_counts[rid] for rid in ordered_rules][::-1]
        colors = [SEVERITY_COLORS.get(rule_severity.get(rid, "LOW"), "#38bdf8") for rid in ordered_rules][::-1]

        y_pos = list(range(len(labels)))
        bars = ax.barh(y_pos, counts, color=colors, height=0.66, edgecolor="#0f172a", linewidth=0.9)
        ax.set_yticks(y_pos)
        ax.set_yticklabels(labels, color=TEXT_PRIMARY, fontsize=9.4)
        ax.xaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
        ax.set_axisbelow(True)

        max_count = max(counts)
        ax.set_xlim(0, max_count + max(1.0, max_count * 0.25))
        ax.set_xticks(range(0, max_count + 2))
        ax.set_xlabel("Cantidad de Hallazgos Detectados", color=TEXT_PRIMARY, fontsize=10.5, fontweight="bold")

        for bar, cnt in zip(bars, counts):
            ax.text(
                bar.get_width() + 0.08,
                bar.get_y() + bar.get_height() / 2.0,
                f"{cnt}",
                va="center",
                ha="left",
                color=TEXT_PRIMARY,
                fontsize=9.5,
                fontweight="bold",
            )

        legend_handles = [
            Patch(facecolor=SEVERITY_COLORS[sev], label=sev) for sev in SEVERITY_ORDER
        ]
        ax.legend(
            handles=legend_handles,
            loc="lower right",
            facecolor=BG_FIGURE,
            edgecolor=GRID_COLOR,
            labelcolor=TEXT_PRIMARY,
            fontsize=9,
            title="Severidad",
            title_fontsize=9.2,
        )
        legend = ax.get_legend()
        if legend is not None:
            legend.get_title().set_color(TEXT_MUTED)

    ax.set_title(
        "Controles CIS Docker v1.6 y CIS Kubernetes v1.8 / PSS Detectados",
        color=TEXT_PRIMARY,
        fontsize=13.5,
        fontweight="bold",
        pad=14,
    )

    fig.tight_layout()
    fig.savefig(out_path, dpi=160, facecolor=BG_FIGURE)
    plt.close(fig)


def _generate_posture_chart(report: AuditReport, out_path: Path) -> None:
    """Gráfico 3: Comparativa de postura de seguridad (Activos Vulnerables vs Hardened)."""
    ordered_assets = sorted(report.assets, key=lambda a: (a.score, a.file_name))

    fig_height = max(4.8, 0.85 * max(len(ordered_assets), 1) + 2.0)
    fig, ax = plt.subplots(figsize=(10.8, fig_height), dpi=160)
    fig.patch.set_facecolor(BG_FIGURE)
    _style_dark_axes(ax)

    if not ordered_assets:
        ax.text(
            0.5,
            0.5,
            "No se auditaron archivos",
            ha="center",
            va="center",
            color=TEXT_MUTED,
            fontsize=12,
            transform=ax.transAxes,
        )
    else:
        labels = [f"{a.file_name}\n({a.asset_type})" for a in ordered_assets]
        scores = [a.score for a in ordered_assets]
        # Dibuja una barra mínima visual de 1.8 cuando el puntaje es 0 para que sea legible.
        display_widths = [s if s > 0 else 1.8 for s in scores]
        colors = [
            "#22c55e" if s >= 90 else ("#eab308" if s >= 60 else "#ef4444")
            for s in scores
        ]

        y_pos = list(range(len(labels)))
        bars = ax.barh(
            y_pos,
            display_widths,
            color=colors,
            height=0.55,
            edgecolor="#0f172a",
            linewidth=1.0,
        )
        ax.set_yticks(y_pos)
        ax.set_yticklabels(labels, color=TEXT_PRIMARY, fontsize=9.8, fontweight="bold")
        ax.set_xlim(0, 146)
        ax.set_ylim(-0.6, len(labels) - 0.1)
        ax.set_xticks([0, 20, 40, 60, 80, 90, 100])
        ax.xaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
        ax.set_axisbelow(True)

        ax.axvline(90, color="#38bdf8", linestyle="--", linewidth=1.4, alpha=0.85)
        ax.text(
            91.2,
            len(labels) - 0.25,
            "Umbral Nota A (90+)",
            color="#38bdf8",
            fontsize=8.8,
            fontweight="bold",
            va="top",
        )

        for bar, asset in zip(bars, ordered_assets):
            finding_word = "hallazgo" if len(asset.findings) == 1 else "hallazgos"
            text_x = max(bar.get_width(), 2.0) + 1.8
            ax.text(
                text_x,
                bar.get_y() + bar.get_height() / 2.0,
                f"{asset.score}/100 (Nota {asset.grade}) · {len(asset.findings)} {finding_word}",
                va="center",
                ha="left",
                color=TEXT_PRIMARY,
                fontsize=9.5,
                fontweight="bold",
            )

        ax.set_xlabel("Puntaje de Postura de Seguridad CIS (0–100)", color=TEXT_PRIMARY, fontsize=10.5, fontweight="bold")

    ax.set_title(
        "Comparativa de Postura CIS: Infraestructura Vulnerable vs. Hardened",
        color=TEXT_PRIMARY,
        fontsize=13.5,
        fontweight="bold",
        pad=16,
    )

    fig.tight_layout()
    fig.savefig(out_path, dpi=160, facecolor=BG_FIGURE)
    plt.close(fig)


def generate_all_charts(report: AuditReport, charts_dir: Path) -> list[Path]:
    """Genera los 3 gráficos PNG ejecutivos dentro del directorio especificado."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    paths = [
        charts_dir / "01_hallazgos_por_severidad.png",
        charts_dir / "02_controles_cis_docker_k8s.png",
        charts_dir / "03_vulnerable_vs_hardened.png",
    ]
    _generate_severity_chart(report, paths[0])
    _generate_controls_chart(report, paths[1])
    _generate_posture_chart(report, paths[2])
    return paths
