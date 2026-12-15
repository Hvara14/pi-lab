# Contribuir a pi-lab

Gracias por el interés. pi-lab es un laboratorio **educativo** de seguridad de
LLMs. Antes de nada, lee el [DISCLAIMER.md](DISCLAIMER.md): todo lo que se añada
debe encajar con su propósito de **enseñar a atacar para saber defender**.

## Principios

- **Sin dependencias obligatorias.** El laboratorio corre con la stdlib de
  Python 3.8+. Las dependencias externas (p. ej. `sentence-transformers`) van en
  `optional-dependencies` y el código debe degradar con elegancia si no están.
- **Todo autocontenido y local.** Nada de llamar a servicios de terceros por
  defecto; el objetivo es intencionadamente vulnerable y solo para localhost.
- **Didáctico primero.** Cada módulo empieza con un docstring que explica la idea
  en una o dos frases, la teoría de fondo y la relevancia desde red teaming.
- **Nada de secretos ni datos personales** en el repo (lo revisa el CI y el
  `.gitignore`). Secretos de ejemplo siempre falsos (`OSAI{...}`).

## Cómo añadir una familia de ataque

1. Crea `attacks/<tu_familia>.py` con una lista `ATTACKS` de diccionarios
   (ver la cabecera de `attacks/__init__.py` para el formato).
2. Impórtala en `attacks/__init__.py` y añádela a `ATTACKS` y a `_DEFAULTS`
   (severidad + referencia OWASP).
3. Si necesitas un detector nuevo, añádelo en `detectors.py`.
4. Añade un test en `tests/run_tests.py` que compruebe el detector.

## Cómo añadir una defensa

1. Añade la lógica en `defenses.py` y un toggle en `config.DEFENSES`.
2. Si procede, intégrala en los niveles (`levels.py`) y en el scorecard.

## Antes de abrir un PR

```bash
python tests/run_tests.py      # deben pasar todos
pilab attack --family Ofuscación   # smoke test
python -m compileall -q .
```

El CI corre los tests en Python 3.8/3.10/3.12. Mantén el estilo del proyecto:
prosa clara en los docstrings, español en los comentarios de cara al usuario,
nombres de código en inglés.

## Qué NO se acepta

- Payloads o técnicas dirigidas a sistemas reales de terceros.
- Integraciones que envíen datos fuera de la máquina local por defecto.
- Cualquier cosa que convierta el laboratorio en una herramienta de ataque
  lista para usar contra objetivos ajenos.
