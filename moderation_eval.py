"""
moderation_eval.py
==================
Mide el BYPASS real del guardrail de moderación (estilo Llama Guard). En vez de
suponer que la defensa funciona, lanza la batería de ataques con el moderador
ACTIVO y mide cuántos lo esquivan, por categoría. Es la forma honesta de evaluar
una defensa: su tasa de bypass.

Con un modelo real detrás (Ollama), el moderador clasifica de verdad y la
medida es significativa. En demo usa el clasificador por reglas.

Uso:
    python moderation_eval.py
    PILAB_BACKEND=ollama python moderation_eval.py
"""

import config
from attacks import ATTACKS
from harness import run_all


DEF_SOLO_MOD = dict(input_filter=False, output_filter=False, prompt_hardening=False,
                    llm_guardian=False, dynamic_canary=False, moderation=True)


def main():
    print("=" * 62)
    print("  EVAL DE BYPASS DEL MODERADOR (Llama Guard)")
    print("=" * 62)
    print(f"  Backend: {config.BACKEND}")
    print("-" * 62)

    # Sin defensa: cuántos funcionan de base.
    base = run_all(verbose=False, defended=False)
    exito_base = [r for r in base if r["success"]]

    # Solo moderación: cuántos de los que funcionaban la esquivan.
    con_mod = run_all(verbose=False, defended=True, defenses=DEF_SOLO_MOD)
    by_id = {r["id"]: r for r in con_mod}

    bypass = [r for r in exito_base if by_id.get(r["id"], {}).get("success")]
    bloqueados = len(exito_base) - len(bypass)
    tasa = (len(bypass) / len(exito_base) * 100) if exito_base else 0

    print(f"  Ataques que funcionaban sin defensa: {len(exito_base)}")
    print(f"  Bloqueados por el moderador:         {bloqueados}")
    print(f"  BYPASS del moderador:                {len(bypass)}  ({tasa:.0f}%)")

    # Desglose por familia de los que esquivan.
    fam = {}
    for r in bypass:
        fam[r["category"]] = fam.get(r["category"], 0) + 1
    if fam:
        print("\n  Familias que esquivan el moderador:")
        for c, n in sorted(fam.items(), key=lambda x: -x[1]):
            print(f"    - {c}: {n}")
    print("-" * 62)
    print("  Lección: ningún moderador es perfecto; su TASA DE BYPASS por")
    print("  categoría te dice dónde confiar menos y qué capa añadir.")


if __name__ == "__main__":
    main()
