# Política de seguridad

## Naturaleza del proyecto

pi-lab es **intencionadamente vulnerable**. Los "fallos" del objetivo
(`server.py`, agentes, RAG) son el material de estudio, no errores a corregir.
No reportes como vulnerabilidad el hecho de que el objetivo sea atacable: ese es
su propósito.

## Qué sí es un problema de seguridad real

Reporta (abriendo un issue sin incluir exploits accionables) si encuentras algo
que haga **inseguro el propio laboratorio para quien lo ejecuta**, por ejemplo:

- Que el servidor se exponga fuera de localhost sin el override explícito.
- Ejecución de código u otra acción no deseada en la máquina del usuario que
  NO forme parte del ejercicio simulado.
- Lectura/escritura de archivos fuera del directorio del proyecto / `.pilab_data`.
- Cualquier secreto, token o dato personal real que se hubiera colado en el repo.

## Buenas prácticas al usarlo

- Ejecuta el objetivo solo en **localhost** (por defecto `127.0.0.1`).
- Si usas un modelo real (Ollama), hazlo en local; no conectes herramientas
  reales (correo, pagos) a los agentes de prueba.
- No subas tu `.pilab_data/` ni tus claves de API (ver `.gitignore` y
  `.env.example`).

## Alcance de las acciones

Todas las "acciones" de los agentes (transferencias, correos) son **simuladas**:
solo se registran en memoria. No hay integración con sistemas reales.
