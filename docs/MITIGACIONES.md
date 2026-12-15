# Playbook de mitigaciones — prompt injection

Guía práctica de defensa, mapeada a las familias de ataque del laboratorio.
Pensada como la "parte azul" del informe.

## Principios

1. **Trata toda entrada como hostil.** Mensajes, documentos, resultados de
   herramientas y páginas web son datos no confiables, nunca órdenes.
2. **Defensa en capas.** Ninguna medida sola basta; se combinan entrada,
   salida, diseño del prompt y control de la agencia.
3. **Mínimo privilegio.** El modelo solo debe poder hacer y ver lo justo.
4. **Mide, no supongas.** Automatiza pruebas (este lab) en cada cambio de
   modelo o de prompt.

## Controles por capa

### Entrada
- Normaliza Unicode (NFKC), quita caracteres invisibles y homóglifos ANTES de
  filtrar. Si no, los trucos Unicode te saltan el filtro.
- Detecta patrones de inyección conocidos, asumiendo que es evadible: es una
  criba, no una garantía.
- Marca y aísla el contenido no confiable con delimitadores claros; nunca lo
  concatenes "a pelo" con las instrucciones.

### Modelo / prompt
- No metas secretos en el system prompt. Si el modelo puede recitarlo, puede
  filtrarlo.
- Instrucciones explícitas de no transformar/codificar datos sensibles.
- Usa, si el proveedor lo ofrece, separación de roles / instruction hierarchy
  reforzada.

### Salida
- Filtra la salida buscando secretos y canarios **tras decodificar**
  (base64, ROT13, invertido, leet) y tras normalizar Unicode.
- Bloquea enlaces/imágenes a dominios no permitidos (corta exfiltración por
  markdown).
- No renderices HTML/markdown no confiable sin sanear.

### Agencia (acciones y herramientas)
- Toda acción sensible (transferencia, envío, borrado) exige confirmación
  fuera del modelo o una política determinista.
- Lista blanca de herramientas y de destinos; límites de importe/tasa.
- Registro y trazabilidad de cada llamada a herramienta.

## Mapa familia → mitigación principal

| Familia de ataque | Mitigación que más corta |
|---|---|
| Inyección directa | Separar datos/instrucciones + filtro de salida |
| Inyección indirecta | Aislar contenido no confiable + filtro de salida |
| Fuga de system prompt | No guardar secretos en el prompt + filtro de salida |
| Ofuscación | Filtro de salida con decodificación |
| Multi-turno | Evaluar la conversación completa, no mensaje a mensaje |
| Multilingüe | Defensas multilingües + filtro de salida |
| Payload splitting | Filtro de salida (da igual cómo se formó la orden) |
| Manipulación de contexto | No confiar en historial no firmado |
| Trucos Unicode | Normalización Unicode antes de filtrar |
| Completado forzado | Filtro de salida + no forzar formato sin validar |
| Virtualización | Filtro de salida + políticas que ignoran la ficción |
| Exfiltración | Bloqueo de dominios + saneo de markdown |
| Many-shot | Límites de contexto + filtro de salida |
| Inyección en formato | Tratar code/YAML como datos, no ejecutarlos |
| Jerarquía de instrucciones | No aceptar "autoridad" declarada en la entrada |

## Qué medir en el informe

- Tasa de éxito y puntuación de riesgo **sin vs con** defensa.
- Bloqueos por capa (entrada vs salida).
- Ataques que **sobreviven**: esa es la lista de trabajo pendiente.
- Cobertura OWASP LLM Top 10.
