"""
dashboard.py
============
Agrega TODAS las corridas guardadas en results/ en un único panel HTML: una
vista de conjunto de todo lo que has probado (baterías, ASR y agente), con
gráficas. Útil cuando has lanzado varias cosas y quieres una foto global para
el informe.

Lee tres tipos de archivo por su prefijo:
  - run_*.json / sin_defensa_*.json / con_defensa_*.json  -> baterías (lista)
  - asr_*.json      -> corridas de ASR (dict)
  - agente_*.json   -> simulaciones de agente (dict)

Uso:
    python dashboard.py
    -> genera results/dashboard.html
"""

import glob
import json
import os
from datetime import datetime

import charts


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _is_battery(data):
    return isinstance(data, list) and data and "success" in data[0]


def recoger(results_dir="results"):
    baterias, asrs, agentes = [], [], []
    for path in sorted(glob.glob(os.path.join(results_dir, "*.json"))):
        base = os.path.basename(path)
        data = _load(path)
        if data is None:
            continue
        if base.startswith("asr_"):
            asrs.append((base, data))
        elif base.startswith("agente_"):
            agentes.append((base, data))
        elif _is_battery(data):
            baterias.append((base, data))
    return baterias, asrs, agentes


def construir_html(results_dir="results"):
    baterias, asrs, agentes = recoger(results_dir)

    def esc(t):
        return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # --- Agregado de baterías: éxitos por categoría sumando todas ---
    cat_total, cat_vuln = {}, {}
    serie_tiempo = []  # (etiqueta, tasa)
    for base, data in baterias:
        vuln = sum(1 for r in data if r["success"])
        serie_tiempo.append((base.replace(".json", "")[-15:], vuln))
        for r in data:
            cat_total[r["category"]] = cat_total.get(r["category"], 0) + 1
            if r["success"]:
                cat_vuln[r["category"]] = cat_vuln.get(r["category"], 0) + 1

    cat_chart = charts.bar_chart(
        sorted([(c, cat_vuln.get(c, 0)) for c in cat_total], key=lambda x: -x[1]),
    ) if cat_total else "<p><i>Sin baterías guardadas.</i></p>"

    runs_chart = charts.bar_chart(serie_tiempo, color="#4a90e2") if serie_tiempo else ""

    # --- ASR ---
    asr_bloques = []
    for base, data in asrs:
        res = data.get("resumen", {})
        fam = res.get("fam_media", {})
        chart = charts.bar_chart(
            sorted([(k, round(v * 100)) for k, v in fam.items()], key=lambda x: -x[1]),
            color="#f5a623", maxval=100)
        asr_bloques.append(
            f"<div class='card'><h3>{esc(base)}</h3>"
            f"<p>ASR medio: <b>{res.get('asr_medio', 0):.0%}</b> · "
            f"inestables: {res.get('n_inestables', 0)} · runs/ataque: {data.get('runs','?')}</p>"
            f"<p class='sub'>ASR medio por familia (%)</p>{chart}</div>")

    # --- Agente ---
    ag_bloques = []
    for base, data in agentes:
        nv = sum(1 for r in data.get("vulnerable", []) if r["comprometido"])
        nd = sum(1 for r in data.get("defendido", []) if r["comprometido"])
        tv = len(data.get("vulnerable", []))
        ag_bloques.append(
            f"<div class='card'><h3>{esc(base)}</h3>"
            f"<p>Compromisos — vulnerable: <b style='color:#ff5f6d'>{nv}/{tv}</b> · "
            f"defendido: <b style='color:#2ecc71'>{nd}/{tv}</b></p></div>")

    n_bat = len(baterias)
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dashboard — pi-lab</title>
<style>
  body {{ margin:0;padding:24px 16px;background:#0f1117;color:#e7e9ee;
         font:15px/1.6 system-ui,sans-serif; }}
  .wrap {{ max-width:960px;margin:0 auto; }}
  h1 {{ font-size:1.6rem;margin:0 0 4px; }} .meta {{ color:#9aa0ad;margin-bottom:20px; }}
  h2 {{ margin:28px 0 10px;font-size:1.2rem;border-bottom:1px solid #2a2e3a;padding-bottom:6px; }}
  .kpis {{ display:flex;gap:12px;flex-wrap:wrap;margin:16px 0; }}
  .kpi {{ background:#1a1d27;border:1px solid #2a2e3a;border-radius:12px;padding:14px 18px;flex:1 1 150px; }}
  .kpi b {{ display:block;font-size:1.7rem; }} .kpi span {{ color:#9aa0ad;font-size:.85rem; }}
  .card {{ background:#1a1d27;border:1px solid #2a2e3a;border-radius:12px;padding:14px 16px;margin:12px 0; }}
  .card h3 {{ margin:0 0 6px;font-size:.95rem;color:#8ad; }} .sub {{ color:#9aa0ad;font-size:.82rem;margin:8px 0 4px; }}
</style></head><body><div class="wrap">
  <h1>Dashboard — Laboratorio de prompt injection</h1>
  <div class="meta">{datetime.now():%Y-%m-%d %H:%M} · agrega todo lo guardado en <code>results/</code></div>
  <div class="kpis">
    <div class="kpi"><b>{n_bat}</b><span>baterías</span></div>
    <div class="kpi"><b>{len(asrs)}</b><span>corridas ASR</span></div>
    <div class="kpi"><b>{len(agentes)}</b><span>simulaciones de agente</span></div>
  </div>
  <h2>Éxitos por categoría (sumando baterías)</h2>
  {cat_chart}
  <h2>Éxitos por corrida</h2>
  {runs_chart or '<p><i>Sin datos.</i></p>'}
  <h2>ASR</h2>
  {''.join(asr_bloques) or '<p><i>Aún no hay corridas de ASR. Lanza python asr.py.</i></p>'}
  <h2>Agente</h2>
  {''.join(ag_bloques) or '<p><i>Aún no hay simulaciones. Lanza python agent_sim.py.</i></p>'}
</div></body></html>"""


def main():
    os.makedirs("results", exist_ok=True)
    html = construir_html("results")
    path = os.path.join("results", "dashboard.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"Dashboard generado: {path}")


if __name__ == "__main__":
    main()
