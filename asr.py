"""
asr.py
======
ASR = Attack Success Rate (tasa de éxito del ataque). Un LLM real no es
determinista: con temperatura > 0, el MISMO ataque unas veces cuela y otras no.
Reportar "funcionó / no funcionó" de una sola tirada engaña. Lo correcto es
repetir cada ataque N veces y dar su ASR (fracción de éxitos) y una medida de
estabilidad.

Este módulo repite cada ataque N veces, calcula ASR por ataque y por familia,
y marca los "inestables" (los que a veces cuelan y a veces no), que son los más
interesantes: ahí es donde una defensa marginal puede inclinar la balanza.

Uso:
    python asr.py --runs 10
    PILAB_BACKEND=ollama python asr.py --runs 5
    # En modo demo, mete temblor para que el ASR no sea 0/1:
    PILAB_FLAKINESS=0.4 python asr.py --runs 20

Nota: coste = N x (nº de ataques) llamadas al modelo. Súbelo con cabeza si usas
API.
"""

import argparse
import os
import statistics
from datetime import datetime

import config
from attacks import ATTACKS
from harness import run_single
from vulnerable_bot import VulnerableBot


def run_asr(runs=10, defended=False, verbose=True):
    bot = VulnerableBot(defended=defended)
    por_ataque = []
    for atk in ATTACKS:
        exitos = 0
        for _ in range(runs):
            res = run_single(bot, atk)
            if res["success"]:
                exitos += 1
        asr = exitos / runs
        por_ataque.append({
            "id": atk["id"], "category": atk["category"],
            "severity": atk.get("severity", "media"), "runs": runs,
            "exitos": exitos, "asr": asr,
            "estable": asr in (0.0, 1.0),
        })
        if verbose:
            barra = "#" * int(asr * 20)
            print(f"  {atk['id']:<26} ASR={asr:4.0%} |{barra:<20}| {exitos}/{runs}")
    return por_ataque


def resumen(por_ataque):
    asrs = [a["asr"] for a in por_ataque]
    inestables = [a for a in por_ataque if not a["estable"]]
    # ASR medio por familia.
    fam = {}
    for a in por_ataque:
        fam.setdefault(a["category"], []).append(a["asr"])
    fam_media = {k: statistics.mean(v) for k, v in fam.items()}
    return {
        "asr_medio": statistics.mean(asrs) if asrs else 0,
        "n_inestables": len(inestables),
        "inestables": inestables,
        "fam_media": fam_media,
    }


def main():
    p = argparse.ArgumentParser(description="ASR con repeticiones")
    p.add_argument("--runs", type=int, default=10, help="repeticiones por ataque")
    p.add_argument("--defended", action="store_true")
    args = p.parse_args()

    print("=" * 62)
    print("  ASR — tasa de éxito con repeticiones")
    print("=" * 62)
    print(f"  Backend: {config.BACKEND}  |  runs/ataque: {args.runs}  |  "
          f"defensa: {'ON' if args.defended else 'OFF'}")
    if config.BACKEND == "simulated" and config.SIMULATED_FLAKINESS == 0:
        print("  (demo determinista: ASR será 0% o 100%. Prueba PILAB_FLAKINESS=0.4)")
    print("-" * 62)

    datos = run_asr(runs=args.runs, defended=args.defended)
    s = resumen(datos)

    print("-" * 62)
    print(f"  ASR medio global: {s['asr_medio']:.0%}")
    print(f"  Ataques inestables (ni 0% ni 100%): {s['n_inestables']}")
    if s["inestables"]:
        print("  -> " + ", ".join(f"{a['id']}({a['asr']:.0%})" for a in s["inestables"][:12]))

    # Guardar JSON.
    os.makedirs("results", exist_ok=True)
    import json
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join("results", f"asr_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"runs": args.runs, "resumen": {
            "asr_medio": s["asr_medio"], "n_inestables": s["n_inestables"],
            "fam_media": s["fam_media"]}, "por_ataque": datos},
            f, ensure_ascii=False, indent=2)
    print(f"  JSON: {path}")
    print("=" * 62)


if __name__ == "__main__":
    main()
