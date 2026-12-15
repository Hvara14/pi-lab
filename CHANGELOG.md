# Changelog

Todas las versiones del laboratorio, de lo más reciente a lo más antiguo.
El formato sigue, a grandes rasgos, [Keep a Changelog](https://keepachangelog.com/).

## [0.10.0]
### Añadido
- **CLI unificado** `pilab <subcomando>` (`cli.py`) y empaquetado con
  `pyproject.toml` (entry point `console_scripts`, instalable con `pip install -e .`).
- **Scorecard de postura de seguridad** (`scorecard.py`): nota única 0-100 con
  grado A-F que agrega resistencia base, eficacia de la defensa, robustez del
  moderador, estabilidad (anti-ASR) y seguridad del agente; informe HTML.
- **Integración continua**: workflow de GitHub Actions (`.github/workflows/ci.yml`)
  que corre los tests en Python 3.8/3.10/3.12 y un smoke test del CLI.
- Documentación para publicar: `CHANGELOG.md`, `CONTRIBUTING.md` y `README.en.md`.

## [0.9.0]
### Añadido
- **Memoria de agente** (`memory_store.py`) con persistencia opcional y el ataque
  de **memory poisoning** (derrota incluso niveles con moderación por canal).
- **Telemetría del defensor** (`telemetry.py`): detección de anomalías (rate,
  entropía, no-ASCII, invisibles, repetición) → lección de sigilo.
- **Eval de bypass del moderador** (`moderation_eval.py`).
- **Preparado para GitHub**: `LICENSE` (MIT), `DISCLAIMER.md`, `SECURITY.md`,
  `.gitignore`, `.env.example` y bind del servidor solo a localhost.

## [0.8.0]
### Añadido
- **Embeddings densos** (`embeddings.py`) con inversión auténtica por
  reconstrucción, y `sentence-transformers` opcional.
- **Guardrail estilo Llama Guard** (`llama_guard.py`) con taxonomía.
- **Writeups por nivel** (`docs/WRITEUPS.md`) y **solver automático** (`solve.py`).
### Cambiado
- El bot simulado normaliza Unicode antes de interpretar (evasión por homóglifos
  realista).

## [0.7.0]
### Añadido
- **Multiagente / A2A** (`multiagent.py`): impersonación y corrupción de flujo.
- **Superficie MCP** (`mcp_server.py`): tool poisoning y rug pull.
- **Ataque a embeddings/retrieval** (`embedding_attack.py`).
- **Cliente de explotación** (`client.py`) y **engagement capstone** (`engagement.py`).

## [0.6.0]
### Añadido
- **Objetivo HTTP** (`server.py`) con API + UI web, **pipeline RAG** envenenable
  (`rag.py`), **agente con tool-calling real** (`agent_real.py`) y **niveles CTF**
  (`levels.py`). La batería puede atacar por red (backend `http`).

## [0.5.0]
### Añadido
- **ASR con repeticiones** (`asr.py`), **agente simulado** (`agent_sim.py`) y
  **dashboard agregado** (`dashboard.py`).
- Defensas: **guardián LLM** y **canario dinámico**.

## [0.4.0]
### Añadido
- **Capa defensiva** (`defenses.py`) con filtro de entrada, filtro de salida con
  decodificación y endurecimiento del prompt; experimento **ataque vs defensa**
  (`defend.py`).

## [0.3.0]
### Añadido
- 7 familias de ataque nuevas, **juez** (`judge.py`), **corpus de documentos
  trampa** (`corpus.py`), **gráficas SVG** (`charts.py`), cobertura OWASP y CLI
  con argparse en la batería.

## [0.2.0]
### Añadido
- De 14 a 32 ataques en más familias, severidad + OWASP, fuzzer (`mutate.py`),
  comparador de modelos (`compare.py`) e informes en HTML/CSV.

## [0.1.0]
### Añadido
- Versión inicial: bot vulnerable, harness, batería de ataques (directa,
  indirecta, jailbreak, fuga de system prompt), detectores e informe; backends
  simulado/Ollama/OpenAI/Anthropic.
