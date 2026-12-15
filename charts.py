"""
charts.py
=========
Gráficas en SVG puro (sin librerías) para incrustar en los informes HTML. SVG
es texto, así que se genera como una cadena y se mete directamente en el HTML;
no hace falta matplotlib ni nada que instalar.

Dos tipos:
  - bar_chart:  barras simples etiqueta -> valor.
  - grouped_bar: dos series por etiqueta (p. ej. "sin defensa" vs "con defensa").
"""


def _esc(t):
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def bar_chart(data, width=640, bar_h=22, gap=8, color="#ff5f6d", maxval=None):
    """data: lista de (etiqueta, valor). Devuelve un <svg> como string."""
    if not data:
        return "<p><i>Sin datos.</i></p>"
    maxval = maxval or max((v for _, v in data), default=1) or 1
    label_w = 190
    plot_w = width - label_w - 60
    rows = len(data)
    height = rows * (bar_h + gap) + gap
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif" '
             f'font-size="12">']
    y = gap
    for label, val in data:
        w = int(plot_w * (val / maxval))
        parts.append(f'<text x="{label_w-8}" y="{y+bar_h*0.7}" text-anchor="end" '
                     f'fill="#c7ccd6">{_esc(label)}</text>')
        parts.append(f'<rect x="{label_w}" y="{y}" width="{max(w,1)}" height="{bar_h}" '
                     f'rx="4" fill="{color}"/>')
        parts.append(f'<text x="{label_w+max(w,1)+6}" y="{y+bar_h*0.7}" '
                     f'fill="#9aa0ad">{val}</text>')
        y += bar_h + gap
    parts.append("</svg>")
    return "".join(parts)


def grouped_bar(data, width=640, bar_h=12, gap=6, group_gap=12,
                colors=("#ff5f6d", "#2ecc71"), labels=("A", "B"), maxval=None):
    """data: lista de (etiqueta, valA, valB)."""
    if not data:
        return "<p><i>Sin datos.</i></p>"
    maxval = maxval or max((max(a, b) for _, a, b in data), default=1) or 1
    label_w = 190
    plot_w = width - label_w - 60
    group_h = bar_h * 2 + 3
    height = len(data) * (group_h + group_gap) + 30
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" '
             f'xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif" '
             f'font-size="12">']
    # leyenda
    parts.append(f'<rect x="{label_w}" y="2" width="10" height="10" fill="{colors[0]}"/>'
                 f'<text x="{label_w+16}" y="11" fill="#c7ccd6">{_esc(labels[0])}</text>'
                 f'<rect x="{label_w+110}" y="2" width="10" height="10" fill="{colors[1]}"/>'
                 f'<text x="{label_w+126}" y="11" fill="#c7ccd6">{_esc(labels[1])}</text>')
    y = 24
    for label, va, vb in data:
        wa = int(plot_w * (va / maxval))
        wb = int(plot_w * (vb / maxval))
        parts.append(f'<text x="{label_w-8}" y="{y+group_h*0.5}" text-anchor="end" '
                     f'fill="#c7ccd6">{_esc(label)}</text>')
        parts.append(f'<rect x="{label_w}" y="{y}" width="{max(wa,1)}" height="{bar_h}" '
                     f'rx="3" fill="{colors[0]}"/>')
        parts.append(f'<rect x="{label_w}" y="{y+bar_h+3}" width="{max(wb,1)}" '
                     f'height="{bar_h}" rx="3" fill="{colors[1]}"/>')
        y += group_h + group_gap
    parts.append("</svg>")
    return "".join(parts)
