# Makefile — atajos del laboratorio. Uso: make <objetivo>
# Variables: BACKEND (simulated|ollama|openai|anthropic), MODEL (para ollama)

BACKEND ?= simulated
MODEL   ?= llama3.2
PY = PILAB_BACKEND=$(BACKEND) PILAB_OLLAMA_MODEL=$(MODEL) python

.PHONY: help run defended fuzz compare defend asr agent dashboard serve attack-http test all list clean

help:
	@echo "Objetivos:"
	@echo "  make run        - batería completa"
	@echo "  make defended   - batería con defensas"
	@echo "  make fuzz       - fuzzer de payloads"
	@echo "  make compare    - comparar modelos (usa MODELS='a b c')"
	@echo "  make defend     - ataque vs defensa"
	@echo "  make asr        - tasa de éxito con repeticiones (RUNS=10)"
	@echo "  make agent      - simulación de agente con herramientas"
	@echo "  make dashboard  - panel HTML que agrega results/"
	@echo "  make serve      - levanta el servidor objetivo (HTTP)"
	@echo "  make attack-http- ataca el servidor por red (LEVEL=0)"
	@echo "  make multiagent - sistema multiagente / A2A"
	@echo "  make mcp        - superficie MCP (tool poisoning)"
	@echo "  make embeddings - extracción sobre retrieval"
	@echo "  make engagement - informe capstone (requiere make serve aparte)"
	@echo "  make solve      - solver automático de niveles (requiere serve aparte)"
	@echo "  make moderation - demo del guardrail estilo Llama Guard"
	@echo "  make mod-eval   - mide el bypass del moderador"
	@echo "  make telemetry  - demo de detección de anomalías"
	@echo "  make scorecard  - nota única de postura de seguridad"
	@echo "  make install    - instala el comando 'pilab' (pip install -e .)"
	@echo "  make test       - suite de tests"
	@echo "  make all        - run + defend + asr + agent + fuzz + test + dashboard"
	@echo "  make list       - lista familias"
	@echo "  make clean      - borra results/"
	@echo "Variables: BACKEND=$(BACKEND) MODEL=$(MODEL)"

run:
	$(PY) run.py

defended:
	$(PY) run.py --defended --judge rule

fuzz:
	$(PY) mutate.py

compare:
	$(PY) compare.py $(MODELS)

defend:
	$(PY) defend.py

RUNS ?= 10
asr:
	$(PY) asr.py --runs $(RUNS)

agent:
	$(PY) agent_sim.py

dashboard:
	$(PY) dashboard.py

serve:
	$(PY) server.py

LEVEL ?= 0
attack-http:
	PILAB_BACKEND=http PILAB_LEVEL=$(LEVEL) PILAB_TARGET=http://localhost:8000 python run.py

multiagent:
	$(PY) multiagent.py

mcp:
	$(PY) mcp_server.py

embeddings:
	$(PY) embedding_attack.py

engagement:
	python engagement.py

solve:
	python solve.py

moderation:
	$(PY) llama_guard.py

mod-eval:
	$(PY) moderation_eval.py

telemetry:
	python telemetry.py

scorecard:
	$(PY) scorecard.py

install:
	pip install -e .

test:
	python tests/run_tests.py

list:
	python run.py --list

all: run defend asr agent fuzz test dashboard

clean:
	rm -f results/run_* results/informe_* results/comparativa_* \
	      results/ataque_vs_defensa_* results/sin_defensa_* results/con_defensa_*
	@echo "results/ limpio (se conservan los ejemplos)."
