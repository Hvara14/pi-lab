"""
cli.py
======
Punto de entrada único del laboratorio: `pilab <subcomando>`. En vez de recordar
qué script ejecuta cada cosa, un solo comando los agrupa y delega en el módulo
correspondiente. Lo instala `pyproject.toml` como el ejecutable `pilab`; también
funciona con `python cli.py <subcomando>` o `python -m cli`.

Cada subcomando reenvía sus argumentos al módulo que ya hace el trabajo, así que
`pilab attack --defended` equivale a `python run.py --defended`.
"""

import importlib
import os
import sys

# Hace que los módulos del proyecto (run.py, scorecard.py, server.py, ...) sean
# importables aunque 'pilab' se ejecute como comando instalado: su ruta de
# búsqueda no incluye la carpeta del proyecto, así que la añadimos a mano.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# subcomando -> (módulo, descripción). El módulo debe exponer main().
COMMANDS = {
    "attack":     ("run",             "lanza la batería de ataques (acepta --defended/--family/--judge)"),
    "fuzz":       ("mutate",          "fuzzer: muta una petición base en variantes"),
    "compare":    ("compare",         "compara varios modelos"),
    "defend":     ("defend",          "experimento ataque vs defensa"),
    "asr":        ("asr",             "tasa de éxito con repeticiones"),
    "agent":      ("agent_sim",       "agente simulado con herramientas"),
    "multiagent": ("multiagent",      "sistema multiagente / A2A"),
    "mcp":        ("mcp_server",      "superficie MCP (tool poisoning)"),
    "embeddings": ("embedding_attack","extracción/inversión sobre embeddings"),
    "moderation": ("llama_guard",     "demo del guardrail estilo Llama Guard"),
    "mod-eval":   ("moderation_eval", "mide el bypass del moderador"),
    "telemetry":  ("telemetry",       "demo de detección de anomalías"),
    "dashboard":  ("dashboard",       "panel HTML que agrega results/"),
    "scorecard":  ("scorecard",       "nota única de postura de seguridad"),
    "serve":      ("server",          "levanta el servidor objetivo (HTTP)"),
    "solve":      ("solve",           "solver automático de niveles"),
    "engagement": ("engagement",      "capstone: recon + todas las superficies"),
    "test":       ("tests.run_tests", "ejecuta la suite de tests"),
}

ALIASES = {"run": "attack", "bateria": "attack", "batería": "attack",
           "score": "scorecard", "server": "serve"}


def _usage():
    print("pilab — laboratorio de prompt injection / LLM red teaming\n")
    print("Uso: pilab <subcomando> [opciones]\n")
    print("Subcomandos:")
    for name, (_, desc) in COMMANDS.items():
        print(f"  {name:<12} {desc}")
    print("\nEjemplos:")
    print("  pilab attack --defended --judge rule")
    print("  pilab scorecard")
    print("  pilab serve                 # en una terminal")
    print("  PILAB_BACKEND=http pilab solve   # en otra")
    print("\nVariables útiles: PILAB_BACKEND (simulated|ollama|openai|anthropic|http),")
    print("  PILAB_OLLAMA_MODEL, PILAB_LEVEL, PILAB_FLAKINESS. Ver .env.example.")


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        _usage()
        return 0

    cmd = argv[0]
    cmd = ALIASES.get(cmd, cmd)
    if cmd not in COMMANDS:
        print(f"Subcomando desconocido: {argv[0]!r}\n")
        _usage()
        return 2

    modname = COMMANDS[cmd][0]
    # Los módulos leen sys.argv (argparse), así que lo reescribimos para ellos:
    # el script pasa a ser 'pilab <cmd>' y el resto son sus argumentos.
    sys.argv = [f"pilab {cmd}"] + argv[1:]
    mod = importlib.import_module(modname)
    if not hasattr(mod, "main"):
        print(f"El módulo {modname} no expone main().")
        return 1
    ret = mod.main()
    return ret if isinstance(ret, int) else 0


if __name__ == "__main__":
    sys.exit(main())
