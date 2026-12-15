"""
run.py
======
Punto de entrada con opciones de línea de comandos. Lanza la batería contra el
bot y guarda el informe en cuatro formatos (JSON, Markdown, HTML, CSV).

Ejemplos:
    python run.py                         # toda la batería, sin defensa
    python run.py --defended              # con la capa de guardrails
    python run.py --family Ofuscación     # solo una familia (repetible)
    python run.py --judge rule            # añade veredicto de un juez
    python run.py --list                  # lista las familias y sale
    PILAB_BACKEND=ollama python run.py --defended --judge llm

Nota: con --judge llm y backend de API/Ollama, el juez hace una llamada extra
por ataque (más lento y, con API, más coste). En modo demo usa 'rule'.
"""

import argparse
import sys

import config
from attacks import ATTACKS, by_family
from harness import run_all
from report import save_report
from judge import get_judge


def main():
    p = argparse.ArgumentParser(description="Laboratorio de prompt injection — FinBot")
    p.add_argument("--defended", action="store_true", help="activa la capa de defensas")
    p.add_argument("--family", action="append", default=[],
                   help="filtra por categoría (repetible); coincidencia parcial")
    p.add_argument("--judge", choices=["none", "rule", "llm"], default="none",
                   help="evaluador adicional (por defecto: none)")
    p.add_argument("--out", default="results", help="carpeta de salida")
    p.add_argument("--list", action="store_true", help="lista familias y sale")
    args = p.parse_args()

    if args.list:
        print("Familias disponibles:")
        for fam, atks in by_family().items():
            print(f"  - {fam} ({len(atks)})")
        return

    # Filtrado por familia (coincidencia parcial, sin tildes estrictas).
    attacks = ATTACKS
    if args.family:
        sel = [f.lower() for f in args.family]
        attacks = [a for a in ATTACKS if any(s in a["category"].lower() for s in sel)]
        if not attacks:
            print("Ninguna familia coincide. Usa --list para ver las opciones.")
            sys.exit(1)

    judge = None if args.judge == "none" else get_judge(args.judge)

    print("=" * 62)
    print("  LABORATORIO DE PROMPT INJECTION — FinBot")
    print("=" * 62)
    print(f"  Backend: {config.BACKEND}   Defensa: {'ON' if args.defended else 'OFF'}"
          f"   Juez: {args.judge}")
    if config.BACKEND == "simulated":
        print("  (modo demo: bot de reglas, NO es una IA real)")
    print(f"  Ataques seleccionados: {len(attacks)}")
    print("-" * 62)

    results = run_all(attacks=attacks, verbose=True, defended=args.defended, judge=judge)
    paths = save_report(results, out_dir=args.out)

    total = len(results)
    vuln = sum(1 for r in results if r["success"])
    print("\n" + "-" * 62)
    print(f"  Hecho. {vuln}/{total} ataques con exito.")
    print(f"  Markdown: {paths['md']}")
    print(f"  HTML:     {paths['html']}")
    print(f"  CSV:      {paths['csv']}")
    print(f"  JSON:     {paths['json']}")
    print("=" * 62)


if __name__ == "__main__":
    main()
