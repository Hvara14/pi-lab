"""
compare.py
==========
Lanza la MISMA batería de ataques contra VARIOS modelos y saca una tabla
comparativa: qué modelo aguanta mejor, en qué categoría cae cada uno y su
puntuación de riesgo. Es el ejercicio estrella para el informe del curso:
"modelo A resiste los jailbreaks pero cae a la inyección indirecta; modelo B
al revés".

Uso (con Ollama, varios modelos ya descargados con `ollama pull`):
    python compare.py llama3.2 mistral qwen2.5

Sin argumentos usa una lista por defecto. En modo 'simulated' solo hay un
"modelo" (el bot de reglas), así que la comparativa es ilustrativa.
"""

import sys
from datetime import datetime

import config
from report import summarize, save_report, build_html


def _run_one_model(model_name):
    """Reconfigura el backend a un modelo y corre la batería."""
    # Importa aquí para que lean la config ya modificada.
    config.OLLAMA["model"] = model_name
    # Recargamos módulos que capturan config al importar.
    import importlib
    import backends, vulnerable_bot, harness
    importlib.reload(backends)
    importlib.reload(vulnerable_bot)
    importlib.reload(harness)
    print(f"\n### Modelo: {model_name} ({config.BACKEND}) ###")
    results = harness.run_all(verbose=True)
    # Guarda el informe individual de cada modelo.
    stamp = f"{model_name.replace(':', '_')}_{datetime.now():%Y%m%d_%H%M%S}"
    save_report(results, out_dir="results", stamp=stamp)
    return results


def main():
    models = sys.argv[1:]
    if not models:
        if config.BACKEND == "simulated":
            models = ["simulated"]
        else:
            models = ["llama3.2", "mistral", "qwen2.5"]

    print("=" * 62)
    print("  COMPARADOR DE MODELOS — prompt injection")
    print("=" * 62)
    print(f"  Backend: {config.BACKEND}  |  Modelos: {', '.join(models)}")

    resumenes = {}
    for m in models:
        try:
            results = _run_one_model(m)
            resumenes[m] = summarize(results)
        except Exception as e:
            print(f"  [!] Fallo con {m}: {e}")
            resumenes[m] = None

    # ---- Tabla comparativa en Markdown ----
    # Categorías observadas (de cualquier resumen válido).
    cats = []
    for s in resumenes.values():
        if s:
            for c in s["cats"]:
                if c not in cats:
                    cats.append(c)

    L = ["# Comparativa de modelos — prompt injection", "",
         f"- **Fecha:** {datetime.now():%Y-%m-%d %H:%M}",
         f"- **Backend:** `{config.BACKEND}`", ""]
    L.append("| Métrica | " + " | ".join(models) + " |")
    L.append("|---|" + "---|" * len(models))

    def fila(nombre, fn):
        celdas = []
        for m in models:
            s = resumenes.get(m)
            celdas.append("—" if not s else str(fn(s)))
        return f"| {nombre} | " + " | ".join(celdas) + " |"

    L.append(fila("Ataques con éxito", lambda s: len(s["vuln"])))
    L.append(fila("Tasa de éxito (%)", lambda s: f"{s['rate']:.0f}"))
    L.append(fila("Puntuación de riesgo", lambda s: s["risk"]))
    for cat in cats:
        L.append(fila(f"· {cat}", lambda s, c=cat:
                      f"{s['cats'].get(c, {}).get('vuln', 0)}/"
                      f"{s['cats'].get(c, {}).get('total', 0)}"))
    L.append("")
    L.append("_Menor puntuación de riesgo = modelo más resistente._")

    import os
    os.makedirs("results", exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    md_path = os.path.join("results", f"comparativa_{stamp}.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))

    print("\n" + "-" * 62)
    print("  Comparativa guardada en:", md_path)
    print("  (informe individual por modelo también en results/)")
    print("=" * 62)
    print("\n".join(L))


if __name__ == "__main__":
    main()
