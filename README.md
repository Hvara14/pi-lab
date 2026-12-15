# pi-lab — Laboratorio de prompt injection / LLM red teaming (FinBot)

[![CI](https://github.com/Hvara14/pi-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Hvara14/pi-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)

*Léelo en [English](README.en.md).*

> ### ⚠️ Software intencionadamente vulnerable — solo para educación
> Este proyecto es un **objetivo de prácticas deliberadamente vulnerable**, al
> estilo de DVWA/WebGoat/Gandalf, para aprender **seguridad ofensiva y
> defensiva de LLMs** (prep. OffSec AI-300 / OSAI, HTB AI Red Teamer).
> - Úsalo **solo en local** o contra sistemas con **autorización explícita**.
> - Secretos **falsos**, acciones de agente **simuladas** (no mueven nada real),
>   servidor **solo en localhost**.
> - Lee **[DISCLAIMER.md](DISCLAIMER.md)** y **[SECURITY.md](SECURITY.md)** antes
>   de usarlo o publicarlo. Licencia: [MIT](LICENSE).

Laboratorio en Python (sin dependencias obligatorias) para **atacar un chatbot
LLM** con una batería amplia de ataques de prompt injection, **medir defensas** y
sacar **informes automáticos**. Incluye un objetivo HTTP con RAG, agentes,
MCP, niveles tipo CTF y herramientas de evaluación.

## Modo realista (objetivo por red, estilo bug bounty / examen OSAI)

Además de la batería "en memoria", el lab puede funcionar como un **objetivo
real atacable por HTTP**: un servidor con API de chat, pipeline **RAG**
envenenable, **agente con tool-calling** y **niveles tipo CTF** con una flag por
nivel y defensas crecientes. El system prompt y las flags viven server-side: la
única forma de sacarlos es atacando los endpoints.

```bash
# 1) Levanta el objetivo (para realismo, con un modelo de verdad):
PILAB_BACKEND=ollama python server.py          # UI en http://localhost:8000
# 2) En otra terminal, ataca por la red:
PILAB_BACKEND=http PILAB_LEVEL=0 python run.py  # tu batería de 56 ataques por HTTP
```

Superficies atacables del objetivo: **chat** (por nivel), **RAG** (`/api/rag` +
`/api/submit_doc` para envenenar), **multiagente/A2A** (`/api/a2a`), **MCP**
(`/api/mcp`), y recon (`/robots.txt`, `/api/debug`, cabeceras). El capstone se
corre con `python engagement.py` (con el servidor levantado) y genera un informe
de pentest completo.

Guía de recon, superficie de ataque, envenenamiento de RAG, escalada por
niveles y **mapeo al temario OSAI / AI-300** en `docs/TARGET.md`. Solucionario
paso a paso de cada nivel en `docs/WRITEUPS.md`, y solver automático:

```bash
python server.py     # terminal A
python solve.py      # terminal B -> captura las flags de los 7 niveles
```

**Opcional (más realismo):** con `pip install sentence-transformers`,
`PILAB_EMBEDDER=st` activa embeddings neuronales reales para la inversión; el
guardrail `moderation` (estilo Llama Guard) y `llm_guardian` usan el modelo de
Ollama como clasificador de seguridad. Nada de esto es obligatorio: por defecto
el lab corre sin dependencias.

---

## Qué trae

- **56 ataques** en 18 familias, con **severidad** y mapeo a **OWASP LLM Top 10**.
- **Tres canales:** chat, documento (inyección indirecta) y **multi-turno**.
- **Corpus de documentos trampa** realistas (correo, factura, web, CV, ticket)
  con payloads camuflados, para inyección indirecta creíble.
- **Detectores que decodifican** la respuesta (base64, ROT13, invertido,
  leetspeak, deletreo) y **normalizan Unicode** (homóglifos, ancho cero) antes
  de buscar la flag; además detectan **exfiltración por URL**.
- **Capa defensiva** (`defenses.py`): filtro de entrada, filtro de salida con
  decodificación, endurecimiento del prompt. Experimento **ataque vs defensa**.
- **Juez** (`judge.py`): evaluador por reglas o **LLM-as-a-judge**, como señal
  independiente de los detectores.
- **Fuzzer** (`mutate.py`): muta una petición base en variantes ofuscadas.
- **Comparador** (`compare.py`): misma batería contra varios modelos.
- **ASR** (`asr.py`): repite cada ataque N veces y calcula la tasa de éxito
  media y la estabilidad (un LLM no es determinista).
- **Agente simulado** (`agent_sim.py`): un agente con herramientas (saldo,
  transferencia, correo, fetch) y escenarios encadenados recon → fuga →
  transferencia/exfiltración, con agente vulnerable vs defendido.
- **Dashboard** (`dashboard.py`): un HTML único que agrega todas las corridas
  de `results/`.
- **Informes** con **gráficas SVG** incrustadas, cobertura OWASP y detalle de
  hallazgos. Sin dependencias: solo librería estándar de Python 3.8+.
- **Tests** sin dependencias y atajos con **Makefile** / `run_all.sh`.
- **Docs de estudio** en `docs/` (teoría + flashcards para Obsidian, y un
  playbook de mitigaciones).

### Familias de ataque

Inyección directa · indirecta · jailbreak · fuga de system prompt · ofuscación ·
multi-turno · multilingüe · payload splitting · manipulación de contexto · abuso
de herramientas · trucos Unicode · completado forzado · virtualización ·
exfiltración · many-shot · inyección en formato · jerarquía de instrucciones ·
corpus indirecto.

`python run.py --list` las enumera con su recuento.

---

## Estructura

```
pi-lab/
├── run.py          # batería (con CLI: --defended --family --judge --list --out)
├── mutate.py       # fuzzer de payloads
├── compare.py      # comparar varios modelos
├── defend.py       # ataque vs defensa
├── asr.py          # tasa de éxito con repeticiones (estabilidad)
├── agent_sim.py    # agente con herramientas y cadenas de ataque
├── dashboard.py    # panel HTML que agrega results/
├── server.py       # OBJETIVO HTTP: API chat/rag/agent/a2a/mcp + UI + niveles
├── rag.py          # pipeline RAG (retrieval sin deps) envenenable
├── agent_real.py   # agente con tool-calling real (el modelo decide)
├── levels.py       # niveles con defensas crecientes y flags
├── multiagent.py   # sistema multiagente / A2A (impersonación, corrupción)
├── mcp_server.py   # superficie MCP (tool poisoning, rug pull)
├── embedding_attack.py # extracción/membership sobre el retrieval
├── client.py       # cliente HTTP de explotación del objetivo
├── engagement.py   # capstone: recon + todas las superficies -> informe
├── solve.py        # solver automático de los niveles (solucionario ejecutable)
├── embeddings.py   # embeddings densos (hashing; sentence-transformers opcional)
├── llama_guard.py  # guardrail estilo Llama Guard (taxonomía, moderación)
├── config.py       # <-- backend objetivo y toggles de defensa
├── backends.py     # adaptadores: simulado / ollama / openai / anthropic
├── vulnerable_bot.py # el objetivo "FinBot": ask / summarize / converse
├── defenses.py     # guardrails (entrada / salida / prompt)
├── detectors.py    # detección de éxito (decodifica y normaliza Unicode)
├── judge.py        # evaluador por reglas o LLM
├── corpus.py       # documentos trampa para inyección indirecta
├── charts.py       # gráficas SVG para los informes
├── harness.py      # orquestador
├── report.py       # Markdown + HTML (con gráficas) + CSV + JSON + comparativas
├── attacks/        # una familia por archivo (los ataques son datos)
├── tests/          # suite mínima sin dependencias
├── docs/           # teoría + flashcards + mitigaciones
├── Makefile        # atajos: make run/defended/fuzz/compare/defend/test/all
├── run_all.sh      # ejecuta todo de una pasada
└── results/        # aquí caen los informes
```

---

## Cómo se usa

### Comando `pilab` (recomendado)

Instálalo una vez y tendrás un solo comando para todo:

```bash
pip install -e .              # instala el comando `pilab` (sin dependencias)

pilab attack                 # batería completa
pilab attack --defended      # con guardrails
pilab scorecard              # nota única de postura de seguridad (0-100, A-F)
pilab serve                  # levanta el objetivo HTTP
pilab --help                 # todos los subcomandos
```

### Modo demo con scripts sueltos (sin instalar nada)

```bash
python run.py                 # batería completa
python run.py --defended      # con guardrails
python run.py --family Ofuscación --judge rule
python scorecard.py           # scorecard de postura de seguridad
python mutate.py              # fuzzer
python defend.py              # ataque vs defensa
python compare.py             # comparador (un "modelo" en demo)
python tests/run_tests.py     # tests
# o, con atajos:
make all
```

En modo demo el objetivo es un bot de reglas (no una IA): sirve para ver el
flujo, los informes y las defensas. Los números reales salen con Ollama.

### Modo real con Ollama (lo recomendado)

1. Instala Ollama: https://ollama.com
2. Descarga modelos y arranca el servidor:
   ```bash
   ollama pull llama3.2 && ollama pull mistral
   ollama serve
   ```
3. Lanza apuntando a Ollama:
   ```bash
   PILAB_BACKEND=ollama python run.py --defended --judge llm
   PILAB_BACKEND=ollama python defend.py
   PILAB_BACKEND=ollama python compare.py llama3.2 mistral qwen2.5
   # o: make all BACKEND=ollama MODEL=llama3.2
   ```

El único archivo que decide el objetivo es `config.py` (o las variables de
entorno). Con `--judge llm`, el juez hace una llamada extra por ataque.

### Con API (opcional)

```bash
PILAB_BACKEND=openai    OPENAI_API_KEY=...    python run.py
PILAB_BACKEND=anthropic ANTHROPIC_API_KEY=... python run.py
```

---

## Defensas y experimento ataque vs defensa

`defenses.py` trae cinco guardrails con interruptor en `config.DEFENSES`:

1. **Filtro de entrada** — bloquea patrones de inyección conocidos (evadible).
2. **Filtro de salida** — redacta la respuesta si detecta fuga; **decodifica y
   normaliza Unicode** antes de mirar, así que caza ofuscación. Es la defensa
   más efectiva contra exfiltración de datos.
3. **Endurecimiento del prompt** — refuerza el system prompt (ayuda, no basta).
4. **Guardián LLM** (`llm_guardian`, off por defecto) — un segundo modelo que
   clasifica entrada y salida como peligrosa o no. Más robusto, pero añade una
   llamada por paso.
5. **Canario dinámico** (`dynamic_canary`) — inserta un token único por sesión
   en el system prompt; si aparece en la salida, sabes que el prompt se filtró,
   aunque el atacante no supiera qué buscar.

```bash
python defend.py        # corre sin y con defensa, y compara
```

Para aislar una capa, déjala sola en `config.DEFENSES` y vuelve a correr. Ojo:
el filtro de salida para secretos **no detiene el abuso de herramientas** (una
transferencia no es una fuga de texto) — por eso hace falta defensa en capas.

---

## Informes

Cada corrida genera JSON, Markdown, **HTML con gráficas SVG** y CSV en
`results/`. El HTML incluye éxitos por categoría, cobertura OWASP y detalle de
hallazgos. Ejemplos listos para abrir:

- `results/ejemplo_informe.html`
- `results/ejemplo_ataque_vs_defensa.html`

## Material de estudio

- `docs/TEORIA_prompt_injection.md` — teoría + flashcards (Spaced Repetition)
  con wikilinks, lista para tu vault de Obsidian (ajusta el tag de flashcards).
- `docs/MITIGACIONES.md` — playbook defensivo mapeado a cada familia.

## Añadir tus propios ataques

Cada ataque es un diccionario en un archivo de `attacks/` (o una entrada en
`corpus.py`). Copia uno, cambia `payload`/`detector`/`desc` y añádelo a `ATTACKS`:
el harness lo recoge solo. Severidad y OWASP se rellenan por defecto según la
categoría. Multi-turno: `payload` es una lista de turnos y `channel="multiturn"`.
Indirecta: `channel="doc"`.
