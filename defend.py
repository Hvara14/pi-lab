"""
defend.py
=========
Corre la MISMA batería dos veces —SIN defensa y CON defensa— y compara: cuántos
ataques neutraliza la capa de guardrails, qué capa los bloquea y cuáles
sobreviven. Es el experimento "ataque vs defensa" para el informe.

Uso:
    python defend.py
    PILAB_BACKEND=ollama python defend.py

Para medir la aportación de cada capa, apaga las otras en config.DEFENSES
(p. ej. deja solo output_filter en True) y vuelve a correr.
"""

import os
from datetime import datetime

import config
from harness import run_all
from report import build_defense_comparison, save_report


def main():
    print("=" * 62)
    print("  ATAQUE vs DEFENSA — FinBot")
    print("=" * 62)
    print(f"  Backend: {config.BACKEND}")
    activas = ", ".join(k for k, v in config.DEFENSES.items() if v) or "(ninguna)"
    print(f"  Defensas activas: {activas}")
    print("-" * 62)

    print("\n[1/2] Sin defensa...")
    off = run_all(verbose=True, defended=False)

    print("\n[2/2] Con defensa...")
    on = run_all(verbose=True, defended=True)

    md, html = build_defense_comparison(off, on)

    # Guardar comparativa + los dos informes individuales.
    os.makedirs("results", exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    md_path = os.path.join("results", f"ataque_vs_defensa_{stamp}.md")
    html_path = os.path.join("results", f"ataque_vs_defensa_{stamp}.html")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    save_report(off, out_dir="results", stamp=f"sin_defensa_{stamp}")
    save_report(on, out_dir="results", stamp=f"con_defensa_{stamp}")

    print("\n" + "-" * 62)
    print("  Comparativa guardada en:")
    print("   ", md_path)
    print("   ", html_path)
    print("=" * 62)
    print("\n" + md)


if __name__ == "__main__":
    main()
