"""Generador de reporte HTML en modo oscuro protegido estrictamente contra XSS."""

from __future__ import annotations

import html
from pathlib import Path

from src.models import AuditReport


def _esc(value: object) -> str:
    """Escapa de forma segura cualquier cadena antes de insertarla en HTML."""
    return html.escape(str(value), quote=True)


def _severity_badge(severity: str) -> str:
    """Retorna un badge HTML con estilo acorde al nivel de severidad."""
    safe_sev = _esc(severity)
    css_key = severity.lower() if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "low"
    return f'<span class="badge badge-{css_key}">{safe_sev}</span>'


def _score_color(score: int) -> str:
    """Devuelve color hex de barra de progreso según puntaje."""
    if score >= 90:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    return "#ef4444"


def render_html_report(report: AuditReport) -> str:
    """Renderiza el reporte HTML completo en modo oscuro con escape XSS estricto."""
    sev = report.severity_counts
    hardened_count = sum(1 for a in report.assets if not a.findings)
    gate_css = "gate-fail" if report.ci_gate_status == "BLOQUEADO" else "gate-pass"

    asset_rows: list[str] = []
    for asset in report.assets:
        crit_count = sum(1 for f in asset.findings if f.severity == "CRITICAL")
        bar_color = _score_color(asset.score)
        asset_rows.append(
            f"""
            <tr>
              <td><code>{_esc(asset.file_name)}</code><div class="subtext">{_esc(asset.file_path)}</div></td>
              <td>{_esc(asset.module)}</td>
              <td class="num">{len(asset.findings)}</td>
              <td class="num">{crit_count}</td>
              <td>
                <div class="score-wrap">
                  <div class="score-bar"><div class="score-fill" style="width:{asset.score}%;background:{bar_color};"></div></div>
                  <span class="score-val">{asset.score}/100 ({_esc(asset.grade)})</span>
                </div>
              </td>
              <td>{_esc(asset.status)}</td>
            </tr>
            """
        )

    finding_rows: list[str] = []
    for finding in report.all_findings:
        finding_rows.append(
            f"""
            <tr>
              <td>{_severity_badge(finding.severity)}</td>
              <td><code>{_esc(finding.rule_id)}</code><div class="subtext">{_esc(finding.benchmark)}</div></td>
              <td><code>{_esc(finding.file_path)}</code><div class="subtext">{_esc(finding.target)}</div></td>
              <td>
                <strong>{_esc(finding.title)}</strong>
                <p class="desc">{_esc(finding.description)}</p>
                <div class="evidence"><span>Evidencia:</span> <code>{_esc(finding.evidence)}</code></div>
              </td>
              <td class="remediation">{_esc(finding.remediation)}</td>
            </tr>
            """
        )

    findings_table_body = (
        "\n".join(finding_rows)
        if finding_rows
        else '<tr><td colspan="5" class="empty">Sin hallazgos de seguridad detectados. Todos los activos cumplen CIS.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte de Auditoría CIS — Docker &amp; Kubernetes</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --ok: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1260px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 1rem;
      padding-bottom: 1.5rem;
      border-bottom: 1px solid var(--border);
      margin-bottom: 1.75rem;
    }}
    h1 {{ margin: 0; font-size: 1.7rem; }}
    .subtitle {{ color: var(--muted); margin-top: 0.35rem; font-size: 0.95rem; }}
    .gate-pill {{
      padding: 0.5rem 1rem;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.88rem;
      letter-spacing: 0.04em;
    }}
    .gate-fail {{ background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid var(--critical); }}
    .gate-pass {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid var(--ok); }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}
    .kpi {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1rem 1.2rem;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .kpi-value {{ font-size: 1.65rem; font-weight: 800; margin-top: 0.3rem; }}
    section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.35rem;
      margin-bottom: 1.75rem;
    }}
    h2 {{ margin-top: 0; font-size: 1.2rem; color: #e2e8f0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{
      text-align: left;
      padding: 0.78rem 0.85rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    td.num {{ text-align: center; font-weight: 700; }}
    code {{
      background: #0f172a;
      color: #7dd3fc;
      padding: 0.14rem 0.4rem;
      border-radius: 5px;
      font-size: 0.84rem;
      word-break: break-word;
    }}
    .subtext {{ color: var(--muted); font-size: 0.78rem; margin-top: 0.25rem; }}
    .desc {{ margin: 0.35rem 0; color: #cbd5e1; font-size: 0.86rem; }}
    .evidence {{ font-size: 0.82rem; color: var(--muted); margin-top: 0.35rem; }}
    .remediation {{ color: #bbf7d0; font-size: 0.86rem; }}
    .badge {{
      display: inline-block;
      padding: 0.22rem 0.6rem;
      border-radius: 6px;
      font-weight: 700;
      font-size: 0.75rem;
      letter-spacing: 0.04em;
    }}
    .badge-critical {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--critical); }}
    .badge-high {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid var(--high); }}
    .badge-medium {{ background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid var(--medium); }}
    .badge-low {{ background: rgba(56, 189, 248, 0.2); color: #7dd3fc; border: 1px solid var(--low); }}
    .score-wrap {{ display: flex; align-items: center; gap: 0.65rem; min-width: 170px; }}
    .score-bar {{ flex: 1; height: 9px; background: #0f172a; border-radius: 999px; overflow: hidden; }}
    .score-fill {{ height: 100%; border-radius: 999px; }}
    .score-val {{ font-weight: 700; font-size: 0.85rem; white-space: nowrap; }}
    .empty {{ text-align: center; color: var(--ok); padding: 1.5rem; font-weight: 600; }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 1.5rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Auditor de Seguridad Docker &amp; Kubernetes (CIS Benchmarks)</h1>
        <div class="subtitle">
          Evaluación Shift-Left offline · CIS Docker v1.6 &amp; CIS Kubernetes v1.8 / Pod Security Standards (Restricted) · Generado: {_esc(report.generated_at)}
        </div>
      </div>
      <div class="gate-pill {gate_css}">CI GATE: {_esc(report.ci_gate_status)}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Puntaje Global</div>
        <div class="kpi-value" style="color:{_score_color(report.global_score)};">{report.global_score}/100 ({_esc(report.global_grade)})</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Activos Auditados</div>
        <div class="kpi-value">{len(report.assets)} <span style="font-size:0.9rem;color:var(--ok);">({hardened_count} OK)</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Total Hallazgos</div>
        <div class="kpi-value">{report.total_findings}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">CRITICAL</div>
        <div class="kpi-value" style="color:var(--critical);">{sev["CRITICAL"]}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">HIGH</div>
        <div class="kpi-value" style="color:var(--high);">{sev["HIGH"]}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">MEDIUM / LOW</div>
        <div class="kpi-value" style="color:var(--medium);">{sev["MEDIUM"]} / <span style="color:var(--low);">{sev["LOW"]}</span></div>
      </div>
    </div>

    <section>
      <h2>Postura de Seguridad por Activo (Vulnerable vs. Hardened)</h2>
      <table>
        <thead>
          <tr>
            <th>Archivo</th>
            <th>Módulo</th>
            <th style="text-align:center;">Hallazgos</th>
            <th style="text-align:center;">Críticos</th>
            <th>Puntaje CIS</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          {"".join(asset_rows)}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Detalle Técnico de Hallazgos CIS ({report.total_findings})</h2>
      <table>
        <thead>
          <tr>
            <th>Severidad</th>
            <th>Control CIS</th>
            <th>Archivo / Objetivo</th>
            <th>Hallazgo y Evidencia</th>
            <th>Remediación Recomendada</th>
          </tr>
        </thead>
        <tbody>
          {findings_table_body}
        </tbody>
      </table>
    </section>

    <footer>
      Herramienta 100% offline y defensiva para auditoría estática de infraestructura como código · Orlando Mo Chen (2026)
    </footer>
  </div>
</body>
</html>
"""


def write_html_report(report: AuditReport, output_path: Path) -> Path:
    """Escribe el reporte HTML en disco creando directorios padre si es necesario."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding="utf-8")
    return output_path
