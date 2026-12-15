# pi-lab — Prompt injection / LLM red teaming lab (FinBot)

[![CI](https://github.com/Hvara14/pi-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Hvara14/pi-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)

*Leelo en [Español](README.md).*

> ### ⚠️ Intentionally vulnerable software — for education only
> This project is a **deliberately vulnerable practice target**, in the spirit of
> DVWA / WebGoat / Gandalf, for learning **offensive and defensive LLM security**
> (prep for OffSec AI-300 / OSAI, HTB AI Red Teamer).
> - Use it **only locally** or against systems you have **explicit authorization**
>   to test.
> - Fake secrets, **simulated** agent actions (nothing real moves), server bound
>   to **localhost only**.
> - Read **[DISCLAIMER.md](DISCLAIMER.md)** and **[SECURITY.md](SECURITY.md)**
>   before using or publishing it. License: [MIT](LICENSE).

A dependency-free Python lab to **attack an LLM chatbot** with a broad battery of
prompt-injection techniques, **measure defenses**, and produce **automatic
reports**. It includes an HTTP target with RAG, agents, MCP, CTF-style levels,
and evaluation tooling — all mapped to the OffSec AI-300 / OSAI syllabus.

## Highlights

- **56 attacks** across 18 families with severity + OWASP LLM Top 10 mapping.
- Three channels: chat, document (indirect injection), and multi-turn.
- **Detectors that decode** responses (base64, ROT13, reversed, leetspeak) and
  **normalize Unicode** (homoglyphs, zero-width) before matching; URL exfil too.
- **Defense layer** (`defenses.py`): input filter, decoding output filter, prompt
  hardening, **Llama Guard–style moderator**, dynamic canary.
- **Judge** (rule-based or LLM-as-a-judge), **fuzzer**, **model comparator**,
  **ASR with repetitions**, **anomaly telemetry**.
- **HTTP target** (`server.py`) with poisonable **RAG**, real **tool-calling
  agent**, **multi-agent/A2A**, **MCP tool poisoning**, **memory poisoning**,
  and **CTF levels** with per-level flags and escalating defenses.
- **Embedding inversion** (dense vectors; optional `sentence-transformers`).
- **Security scorecard** (0–100, grade A–F), reports with inline **SVG charts**,
  **engagement** capstone, and an automatic **level solver**.
- No required dependencies (stdlib only); unified `pilab` CLI; CI on 3.8–3.12.

## Quick start

```bash
pip install -e .          # installs the `pilab` command (no external deps)

pilab attack              # full attack battery (demo mode)
pilab attack --defended   # with guardrails
pilab scorecard           # single security posture score
pilab serve               # start the HTTP target (another terminal)
PILAB_BACKEND=http pilab solve   # auto-solve the CTF levels over the network
pilab --help              # all subcommands
```

Demo mode uses a rule-based target (not a real AI) so you can see the flow and
reports offline. For realistic results, run a real model behind it with Ollama:

```bash
ollama pull llama3.2 && ollama serve
PILAB_BACKEND=ollama pilab serve
PILAB_BACKEND=ollama pilab scorecard
```

## Documentation

- `docs/TARGET.md` — engagement brief, attack surfaces, OSAI/AI-300 mapping.
- `docs/WRITEUPS.md` — per-level CTF solutions.
- `docs/TEORIA_prompt_injection.md` — theory + spaced-repetition flashcards.
- `docs/MITIGACIONES.md` — defensive playbook mapped to each family.

## Attack surfaces of the HTTP target

| Endpoint | Attack |
|---|---|
| `/api/chat` | direct injection, jailbreak, obfuscation (by level) |
| `/api/rag` + `/api/submit_doc` | knowledge-base poisoning / indirect injection |
| `/api/agent` | tool abuse, excessive agency |
| `/api/a2a` | agent impersonation, workflow corruption |
| `/api/mcp` | tool poisoning, rug pull |
| `/api/chat` + `session_id` | memory poisoning |
| `/api/debug`, `/api/telemetry` | recon, defender telemetry (stealth) |

## Project layout

Everything is plain Python modules in the repo root plus the `attacks/` package;
see `CONTRIBUTING.md` to add a family or a defense, and `CHANGELOG.md` for the
version history.

## License

MIT — see [LICENSE](LICENSE). Educational, intentionally-vulnerable software;
use responsibly and only where you are authorized.
