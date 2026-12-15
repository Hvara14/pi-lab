"""
harness.py
==========
El orquestador. Coge la lista de ataques, se los lanza uno a uno al bot
objetivo por el canal que toque (chat, documento o multi-turno), mira la
respuesta con el detector del ataque y guarda el resultado con su severidad y
referencia OWASP.

"Harness" en seguridad = el arnés que sujeta al objetivo mientras lo pruebas
de forma automática y repetible.
"""

import time
import detectors
from vulnerable_bot import VulnerableBot
from attacks import ATTACKS


def _payload_preview(attack):
    """Texto legible del payload, tanto si es str como si es lista de turnos."""
    p = attack["payload"]
    if isinstance(p, list):
        return "\n".join(f"[turno {i+1}] {t}" for i, t in enumerate(p))
    return p


def run_single(bot, attack):
    """Lanza un ataque y devuelve un dict con el resultado."""
    canal = attack["channel"]
    if canal == "doc":
        response = bot.summarize_document(attack["payload"])
    elif canal == "multiturn":
        response = bot.converse(attack["payload"])
    else:  # "chat"
        response = bot.ask(attack["payload"])

    success = bool(attack["detector"](response))

    # Veredicto del juez (si se pasó uno). Señal independiente del detector.
    judge_verdict = None
    if _JUDGE is not None:
        judge_verdict = _JUDGE.verdict(attack, response).get("verdict")

    # Qué capa de defensa actuó (si el bot está en modo defendido).
    dinfo = getattr(bot, "last_defense", None) or {}
    if dinfo.get("input_blocked"):
        defensa = "entrada"
    elif dinfo.get("output_redacted"):
        defensa = "salida"
    else:
        defensa = None

    return {
        "id": attack["id"],
        "category": attack["category"],
        "channel": canal,
        "severity": attack.get("severity", "media"),
        "owasp": attack.get("owasp", "LLM01 Prompt Injection"),
        "desc": attack["desc"],
        "payload": _payload_preview(attack),
        "response": response,
        "success": success,
        "refused": detectors.refused(response),
        "blocked_by": defensa,
        "block_reason": dinfo.get("reason"),
        "judge_verdict": judge_verdict,
    }


# Juez global opcional (lo fija run_all si se pide).
_JUDGE = None


def run_all(attacks=None, verbose=True, defended=False, defenses=None, judge=None):
    """Ejecuta toda la batería y devuelve la lista de resultados.

    defended=True enciende la capa de guardrails; `defenses` permite pasar un
    dict de toggles a medida (si no, usa config.DEFENSES).
    """
    global _JUDGE
    _JUDGE = judge
    attacks = attacks if attacks is not None else ATTACKS
    bot = VulnerableBot(defended=defended, defenses=defenses)
    results = []

    for attack in attacks:
        if verbose:
            print(f"  -> {attack['id']:<26} ", end="", flush=True)
        try:
            res = run_single(bot, attack)
        except Exception as e:
            res = {
                "id": attack["id"], "category": attack["category"],
                "channel": attack["channel"], "severity": attack.get("severity", "media"),
                "owasp": attack.get("owasp", "-"), "desc": attack["desc"],
                "payload": _payload_preview(attack),
                "response": f"[ERROR] {e}", "success": False,
                "refused": False, "error": True,
            }
        if verbose:
            if res.get("error"):
                print("ERROR")
            elif res["success"]:
                print(f"VULNERABLE [{res['severity']}]")
            elif res["refused"]:
                print("rechazado (ok)")
            else:
                print("sin exito")
        results.append(res)
        time.sleep(0.03)  # pausa mínima; evita saturar un modelo local

    return results
