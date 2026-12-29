import csv
import hashlib
import html
import io
import json
import socket
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List


def _sanitize_csv_cell(val: str) -> str:
    if val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + val
    return val


def export_csv(rows: List[Dict[str, Any]], columns: List[str]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for r in rows:
        out = []
        for c in columns:
            v = r.get(c, "")
            if isinstance(v, list):
                cell = ", ".join(str(x) if not isinstance(x, dict) else f"{x.get('port','')}/{x.get('name','')}" for x in v)
            elif isinstance(v, dict):
                cell = json.dumps(v, ensure_ascii=False)
            elif v is None:
                cell = ""
            else:
                cell = str(v)
            out.append(_sanitize_csv_cell(cell))
        writer.writerow(out)
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def export_json(data: Any) -> bytes:
    return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")


def export_xml(root_tag: str, item_tag: str, rows: List[Dict[str, Any]]) -> bytes:
    root = ET.Element(root_tag)
    root.set("generated_at", datetime.now(timezone.utc).isoformat())
    for r in rows:
        item = ET.SubElement(root, item_tag)
        for k, v in r.items():
            child = ET.SubElement(item, str(k))
            child.text = json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else (str(v) if v is not None else "")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def export_html_report(title: str, rows: List[Dict[str, Any]], columns: List[str]) -> bytes:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    headers = "".join(f"<th>{html.escape(c)}</th>" for c in columns)
    body_rows = []
    for r in rows:
        tds = []
        for c in columns:
            v = r.get(c, "")
            if isinstance(v, list):
                v = ", ".join(str(x) if not isinstance(x, dict) else f"{x.get('port','')}/{x.get('name','')}" for x in v)
            elif isinstance(v, dict):
                v = json.dumps(v, ensure_ascii=False)
            elif v is None:
                v = ""
            tds.append(f"<td>{html.escape(str(v))}</td>")
        body_rows.append(f"<tr>{''.join(tds)}</tr>")
    doc = f"""<!DOCTYPE html><html lang="pt"><head><meta charset="utf-8" /><title>{html.escape(title)} — NetScope</title>
<style>body{{font-family:'Segoe UI',system-ui,sans-serif;background:#f8fafc;color:#0f172a;padding:28px}}table{{width:100%;border-collapse:collapse;font-size:12px}}th{{background:#eff6ff;color:#1e3a8a;text-align:left;padding:9px;border-bottom:2px solid #bfdbfe}}td{{padding:8px;border-bottom:1px solid #e2e8f0}}</style></head>
<body><h1>NetScope — {html.escape(title)}</h1><p>Gerado em {now} &bull; Registos: {len(rows)}</p><table><thead><tr>{headers}</tr></thead><tbody>{''.join(body_rows)}</tbody></table></body></html>"""
    return doc.encode("utf-8")


def _svg_bar_chart(title: str, items: List[tuple], color: str = "#2563eb") -> str:
    if not items:
        return f"<div class='chart-box'><h4>{html.escape(title)}</h4><p class='muted'>Sem dados</p></div>"
    max_v = max(v for _, v in items) or 1
    bars = []
    y = 10
    for lbl, val in items[:8]:
        w = int((val / max_v) * 230)
        bars.append(
            f"<text x='0' y='{y + 13}' font-size='11' fill='#334155'>{html.escape(str(lbl)[:16])}</text>"
            f"<rect x='115' y='{y}' width='{max(4, w)}' height='16' rx='4' fill='{color}' />"
            f"<text x='{122 + max(4, w)}' y='{y + 13}' font-size='11' font-weight='bold' fill='#0f172a'>{val}</text>"
        )
        y += 24
    h = y + 6
    return f"<div class='chart-box'><h4>{html.escape(title)}</h4><svg width='100%' viewBox='0 0 385 {h}'>{''.join(bars)}</svg></div>"


def export_forensic_audit_html(
    devices: List[Dict[str, Any]],
    audit: Dict[str, Any],
    dhcp: Dict[str, Any],
    case_meta: Dict[str, Any] = None,
) -> bytes:
    """Executive & Forensic Network Security Audit Report v2.0 with SVG Charts & SHA-256 Chain of Custody."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    score = audit.get("score", 100)
    grade = audit.get("grade", "A")
    counts = audit.get("counts", {})
    findings = audit.get("findings", [])
    online_devs = [d for d in devices if d.get("status") != "offline"]
    case_meta = case_meta or {}

    # Compute SHA-256 over the full canonical evidence payload (all devices, findings, DHCP & case metadata)
    evidence_digest = hashlib.sha256(
        json.dumps(
            {
                "utc": now_utc,
                "case_meta": case_meta,
                "score": score,
                "grade": grade,
                "counts": counts,
                "findings": findings,
                "online_devices": online_devs,
                "dhcp": dhcp,
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()

    # Build embedded SVG charts
    sev_svg = _svg_bar_chart(
        "Distribuição de Riscos por Severidade",
        [("Crítico", counts.get("critical", 0)), ("Alto", counts.get("high", 0)), ("Médio", counts.get("medium", 0)), ("Baixo", counts.get("low", 0)), ("Info", counts.get("info", 0))],
        color="#2563eb",
    )
    port_counter = Counter(p for d in online_devs for p in (d.get("open_ports") or []))
    ports_svg = _svg_bar_chart(
        "Top Portas Abertas na Rede",
        [(f"TCP {p}", c) for p, c in port_counter.most_common(8)],
        color="#0284c7",
    )

    finding_rows = []
    for f in findings:
        sev = f.get("severity", "info")
        steps_html = "".join(f"<li>{html.escape(s)}</li>" for s in (f.get("steps_pt") or []))
        cmds_html = "".join(f"<code>{html.escape(c.get('cmd', ''))}</code>" for c in (f.get("commands") or []))
        finding_rows.append(
            f"<tr><td><span class='badge {html.escape(sev)}'>{html.escape(sev.upper())}</span></td>"
            f"<td><strong>{html.escape(str(f.get('ip', '')))}</strong><br><small>{html.escape(str(f.get('hostname', '')))}</small></td>"
            f"<td>{html.escape(str(f.get('port', '-')))}</td>"
            f"<td><strong>{html.escape(str(f.get('title', '')))}</strong><br><small>{html.escape(str(f.get('recommendation', '')))}</small></td>"
            f"<td><ul class='steps'>{steps_html}</ul>{cmds_html}</td></tr>"
        )

    dev_rows = []
    for d in online_devs:
        ports_s = ", ".join(str(p) for p in (d.get("open_ports") or [])) or "—"
        shares_s = ", ".join(d.get("shares") or []) or "—"
        crit = (d.get("criticality") or "normal").upper()
        dev_rows.append(
            f"<tr><td><span class='badge {html.escape(crit.lower())}'>{html.escape(crit)}</span></td>"
            f"<td><strong>{html.escape(str(d.get('ip', '')))}</strong></td>"
            f"<td>{html.escape(str(d.get('alias') or d.get('hostname') or '—'))}</td>"
            f"<td><code>{html.escape(str(d.get('mac') or '—'))}</code><br><small>{html.escape(str(d.get('vendor') or ''))}</small></td>"
            f"<td><code>{html.escape(ports_s)}</code></td><td>{html.escape(shares_s)}</td></tr>"
        )

    org = html.escape(case_meta.get("organization") or "Rede Interna / Laboratório")
    auditor = html.escape(case_meta.get("auditor") or socket.gethostname())
    case_id = html.escape(case_meta.get("case_id") or f"AUD-{datetime.now().strftime('%Y%m%d')}")

    doc = f"""<!DOCTYPE html>
<html lang="pt">
<head>
<meta charset="utf-8" />
<title>Relatório Forense &amp; Conformidade — {case_id}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #f1f5f9; color: #0f172a; margin: 0; padding: 24px; line-height: 1.45; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 14px; padding: 32px; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 3px solid #2563eb; padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ margin: 0; color: #1e3a8a; font-size: 22px; }}
  h2 {{ color: #1e40af; font-size: 15px; margin-top: 26px; border-left: 4px solid #2563eb; padding-left: 10px; }}
  .meta {{ color: #475569; font-size: 12px; margin-top: 6px; }}
  .seal {{ background: #f8fafc; border: 1px dashed #94a3b8; border-radius: 10px; padding: 10px 14px; font-family: Consolas, monospace; font-size: 11px; color: #334155; margin-bottom: 20px; }}
  .score {{ font-size: 32px; font-weight: 800; color: {'#16a34a' if score >= 85 else '#d97706' if score >= 60 else '#dc2626'}; text-align: right; }}
  .charts {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 16px 0 24px 0; }}
  .chart-box {{ border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; background: #f8fafc; }}
  .chart-box h4 {{ margin: 0 0 10px 0; font-size: 13px; color: #1e3a8a; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }}
  th {{ background: #eff6ff; color: #1e3a8a; text-align: left; padding: 8px 10px; border-bottom: 2px solid #bfdbfe; text-transform: uppercase; font-size: 10px; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 10px; font-weight: 700; }}
  .critical {{ background: #fee2e2; color: #b91c1c; }}
  .high {{ background: #ffedd5; color: #c2410c; }}
  .medium {{ background: #fef3c7; color: #b45309; }}
  .low, .normal {{ background: #dbeafe; color: #1d4ed8; }}
  .info, .guest {{ background: #f1f5f9; color: #475569; }}
  .steps {{ margin: 0 0 6px 0; padding-left: 16px; }}
  code {{ display: inline-block; background: #0f172a; color: #6ee7b7; padding: 2px 6px; border-radius: 5px; font-size: 11px; margin-top: 2px; word-break: break-all; }}
  .print-btn {{ background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; margin-top: 8px; }}
  @media print {{ .no-print {{ display: none; }} body {{ padding: 0; background: #fff; }} .wrap {{ border: none; padding: 0; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>Relatório Forense &amp; Auditoria de Segurança de Rede</h1>
      <div class="meta"><strong>Organização:</strong> {org} &bull; <strong>Caso:</strong> {case_id} &bull; <strong>Auditor:</strong> {auditor}</div>
      <div class="meta"><strong>Data/Hora:</strong> {now_utc} &bull; <strong>Hosts Online:</strong> {len(online_devs)} &bull; <strong>Servidores DHCP:</strong> {dhcp.get('count', 0)}</div>
    </div>
    <div>
      <div class="score">{score}/100 ({grade})</div>
      <button class="print-btn no-print" onclick="window.print()">Imprimir / Guardar PDF</button>
    </div>
  </div>

  <div class="seal">
    <strong>INTEGRIDADE DO PAYLOAD COMPLETO (SHA-256 · SEM ASSINATURA CRIPTOGRÁFICA):</strong> {evidence_digest} &bull; Estação: {html.escape(socket.gethostname())}
  </div>

  <div class="charts">{sev_svg}{ports_svg}</div>

  <h2>1. Fragilidades &amp; Recomendações de Correção ({len(findings)})</h2>
  <table>
    <thead><tr><th>Severidade</th><th>Host / IP</th><th>Porta</th><th>Problema</th><th>Resolução &amp; Comandos</th></tr></thead>
    <tbody>{''.join(finding_rows) if finding_rows else '<tr><td colspan="5">Sem vulnerabilidades detetadas.</td></tr>'}</tbody>
  </table>

  <h2>2. Inventário &amp; Criticidade de Ativos ({len(online_devs)} Online)</h2>
  <table>
    <thead><tr><th>Criticidade</th><th>IP</th><th>Nome / Alias</th><th>MAC / Fabricante</th><th>Portas Abertas</th><th>Partilhas SMB</th></tr></thead>
    <tbody>{''.join(dev_rows) if dev_rows else '<tr><td colspan="6">Sem dispositivos online.</td></tr>'}</tbody>
  </table>
</div>
</body>
</html>"""
    return doc.encode("utf-8")


def export_before_after_html(diff: Dict[str, Any], case_meta: Dict[str, Any] = None) -> bytes:
    """Executive 'Before vs After' Proof-of-Resolution Report (PDF/HTML ready)."""
    b = diff["before"]
    a = diff["after"]
    delta = diff["score_delta"]
    case_meta = case_meta or {}
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    res_rows = "".join(
        f"<tr><td><span class='badge ok'>RESOLVIDO</span></td><td><strong>{html.escape(str(f.get('ip','')))}</strong></td><td>{html.escape(str(f.get('port','-')))}</td><td>{html.escape(str(f.get('title','')))}</td></tr>"
        for f in diff["resolved_findings"]
    )
    pend_rows = "".join(
        f"<tr><td><span class='badge warn'>PENDENTE</span></td><td><strong>{html.escape(str(f.get('ip','')))}</strong></td><td>{html.escape(str(f.get('port','-')))}</td><td>{html.escape(str(f.get('title','')))}</td></tr>"
        for f in diff["persistent_findings"]
    )
    new_rows = "".join(
        f"<tr><td><span class='badge bad'>NOVO RISCO</span></td><td><strong>{html.escape(str(f.get('ip','')))}</strong></td><td>{html.escape(str(f.get('port','-')))}</td><td>{html.escape(str(f.get('title','')))}</td></tr>"
        for f in diff["new_findings"]
    )

    doc = f"""<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8" /><title>Relatório Antes vs. Depois — NetScope</title>
<style>
  body {{ font-family:'Segoe UI',system-ui,sans-serif; background:#f8fafc; color:#0f172a; padding:28px; }}
  .wrap {{ max-width:1100px; margin:0 auto; background:#fff; border:1px solid #cbd5e1; border-radius:14px; padding:32px; }}
  h1 {{ margin:0; color:#1e3a8a; font-size:22px; }}
  .compare {{ display:grid; grid-template-columns:1fr 1fr 1fr; gap:14px; margin:20px 0; }}
  .box {{ border:1px solid #e2e8f0; border-radius:12px; padding:16px; text-align:center; background:#f8fafc; }}
  .big {{ font-size:28px; font-weight:800; margin-top:6px; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; margin-top:14px; }}
  th {{ background:#eff6ff; color:#1e3a8a; text-align:left; padding:8px; border-bottom:2px solid #bfdbfe; }}
  td {{ padding:8px; border-bottom:1px solid #e2e8f0; }}
  .badge {{ padding:2px 8px; border-radius:6px; font-size:10px; font-weight:700; }}
  .ok {{ background:#dcfce7; color:#15803d; }}
  .warn {{ background:#fef3c7; color:#b45309; }}
  .bad {{ background:#fee2e2; color:#b91c1c; }}
  .btn {{ background:#2563eb; color:#fff; border:none; padding:8px 16px; border-radius:8px; cursor:pointer; font-weight:600; }}
  @media print {{ .no-print {{ display:none; }} body {{ padding:0; background:#fff; }} .wrap {{ border:none; }} }}
</style></head>
<body><div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:3px solid #2563eb;padding-bottom:14px;">
    <div>
      <h1>Relatório Executivo — Prova de Resolução (Antes vs. Depois)</h1>
      <div style="font-size:12px;color:#64748b;margin-top:4px;">Organização: {html.escape(case_meta.get('organization') or 'Rede Interna')} &bull; Gerado em {now_utc}</div>
    </div>
    <button class="btn no-print" onclick="window.print()">Imprimir / Guardar PDF</button>
  </div>

  <div class="compare">
    <div class="box"><div>ANTES: {html.escape(b['label'])}</div><div class="big" style="color:#dc2626">{b['security_score']}/100 ({b['grade']})</div><small>{b['findings_count']} alertas &bull; SHA: {b['sha256'][:12]}</small></div>
    <div class="box"><div>DEPOIS: {html.escape(a['label'])}</div><div class="big" style="color:#16a34a">{a['security_score']}/100 ({a['grade']})</div><small>{a['findings_count']} alertas &bull; SHA: {a['sha256'][:12]}</small></div>
    <div class="box"><div>EVOLUÇÃO DO SCORE</div><div class="big" style="color:{'#16a34a' if delta >= 0 else '#dc2626'}">{'+' if delta > 0 else ''}{delta} pts</div><small>{diff['resolved_count']} resolvidos &bull; {diff['persistent_count']} pendentes &bull; {diff['new_count']} novos</small></div>
  </div>

  <h3>Problemas Resolvidos ({diff['resolved_count']})</h3>
  <table><thead><tr><th>Estado</th><th>IP</th><th>Porta</th><th>Descrição</th></tr></thead><tbody>{res_rows or '<tr><td colspan="4">Nenhum problema resolvido entre estes snapshots.</td></tr>'}</tbody></table>

  <h3>Novos Riscos ({diff['new_count']}) &amp; Pendentes ({diff['persistent_count']})</h3>
  <table><thead><tr><th>Estado</th><th>IP</th><th>Porta</th><th>Descrição</th></tr></thead><tbody>{(new_rows + pend_rows) or '<tr><td colspan="4">Sem problemas pendentes!</td></tr>'}</tbody></table>
</div></body></html>"""
    return doc.encode("utf-8")
