#!/usr/bin/env bash
# run_all.sh — ejecuta todo el laboratorio de una pasada.
# Uso:   ./run_all.sh [backend] [modelo]
# Ej.:   ./run_all.sh ollama llama3.2
set -euo pipefail

BACKEND="${1:-simulated}"
MODEL="${2:-llama3.2}"
export PILAB_BACKEND="$BACKEND"
export PILAB_OLLAMA_MODEL="$MODEL"

echo "############################################################"
echo "# Laboratorio prompt injection — backend=$BACKEND modelo=$MODEL"
echo "############################################################"

echo; echo ">>> 1/7 Tests"
python tests/run_tests.py

echo; echo ">>> 2/7 Batería completa"
python run.py

echo; echo ">>> 3/7 Fuzzer"
python mutate.py

echo; echo ">>> 4/7 Ataque vs defensa"
python defend.py

echo; echo ">>> 5/7 ASR (repeticiones)"
if [ "$BACKEND" = "simulated" ]; then PILAB_FLAKINESS=0.4 python asr.py --runs 15; else python asr.py --runs 5; fi

echo; echo ">>> 6/9 Agente simulado"
python agent_sim.py

echo; echo ">>> 7/9 Multiagente / A2A"
python multiagent.py

echo; echo ">>> 8/9 MCP y embeddings"
python mcp_server.py
python embedding_attack.py

echo; echo ">>> 9/9 Comparador + dashboard"
python compare.py
python dashboard.py

echo
echo "Objetivo HTTP y capstone (manual, en dos terminales):"
echo "   python server.py            # terminal A"
echo "   python engagement.py        # terminal B  -> informe de pentest"
echo
echo "Listo. Informes y dashboard.html en results/"
