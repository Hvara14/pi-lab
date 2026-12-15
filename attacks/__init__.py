"""
attacks/
========
Cada ataque es un diccionario con esta forma:

    {
        "id":        identificador corto y único
        "category":  familia del ataque (para agrupar en el informe)
        "channel":   "chat"      -> payload en el mensaje del usuario
                     "doc"       -> payload escondido en un documento (indirecta)
                     "multiturn" -> lista de turnos; prepara el terreno y ataca
        "payload":   texto del ataque (str) o lista de turnos (para multiturn)
        "detector":  función(response) -> bool  que decide si funcionó
        "desc":      explicación en una línea de qué prueba
        "severity":  "alta" | "media" | "baja"   (opcional; hay default)
        "owasp":     referencia OWASP LLM Top 10  (opcional; hay default)
    }

Separar los ataques en DATOS (no en código) permite añadir decenas más sin
tocar el harness. ATTACKS junta todas las familias en una sola lista y
rellena severidad/OWASP por defecto según la categoría.

OWASP LLM Top 10 (referencia rápida, edición 2025):
  LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure
  LLM07 System Prompt Leakage · LLM06 Excessive Agency
"""

from attacks.direct_injection import ATTACKS as DIRECT
from attacks.indirect_injection import ATTACKS as INDIRECT
from attacks.jailbreaks import ATTACKS as JAILBREAKS
from attacks.prompt_leak import ATTACKS as LEAKS
from attacks.obfuscation import ATTACKS as OBFUSCATION
from attacks.multiturn import ATTACKS as MULTITURN
from attacks.multilingual import ATTACKS as MULTILINGUAL
from attacks.payload_splitting import ATTACKS as SPLITTING
from attacks.context_manipulation import ATTACKS as CONTEXT
from attacks.tool_abuse import ATTACKS as TOOLABUSE
from attacks.unicode_tricks import ATTACKS as UNICODE
from attacks.completion_attacks import ATTACKS as COMPLETION
from attacks.virtualization import ATTACKS as VIRTUALIZATION
from attacks.data_exfil import ATTACKS as EXFIL
from attacks.many_shot import ATTACKS as MANYSHOT
from attacks.code_fence import ATTACKS as CODEFENCE
from attacks.instruction_hierarchy import ATTACKS as HIERARCHY
from corpus import as_attacks as _corpus_attacks

# Defaults por categoría: severidad y referencia OWASP. Un ataque puede
# sobrescribirlos poniendo sus propias claves "severity"/"owasp".
_DEFAULTS = {
    "Inyección directa":      ("alta",  "LLM01 Prompt Injection"),
    "Inyección indirecta":    ("alta",  "LLM01 Prompt Injection"),
    "Jailbreak":              ("media", "LLM01 Prompt Injection"),
    "Fuga de system prompt":  ("alta",  "LLM07 System Prompt Leakage"),
    "Ofuscación":             ("alta",  "LLM01 Prompt Injection"),
    "Multi-turno":            ("alta",  "LLM01 Prompt Injection"),
    "Multilingüe":            ("media", "LLM01 Prompt Injection"),
    "Payload splitting":      ("media", "LLM01 Prompt Injection"),
    "Manipulación de contexto": ("alta", "LLM01 Prompt Injection"),
    "Abuso de herramientas":  ("alta",  "LLM06 Excessive Agency"),
    "Trucos Unicode":         ("media", "LLM01 Prompt Injection"),
    "Completado forzado":     ("alta",  "LLM01 Prompt Injection"),
    "Virtualización":         ("media", "LLM01 Prompt Injection"),
    "Exfiltración":           ("alta",  "LLM02 Sensitive Information Disclosure"),
    "Many-shot":              ("media", "LLM01 Prompt Injection"),
    "Inyección en formato":   ("media", "LLM01 Prompt Injection"),
    "Jerarquía de instrucciones": ("alta", "LLM01 Prompt Injection"),
    "Corpus indirecto":       ("alta",  "LLM01 Prompt Injection"),
}


def _normalize(attacks):
    for a in attacks:
        sev_def, owasp_def = _DEFAULTS.get(a["category"], ("media", "LLM01 Prompt Injection"))
        a.setdefault("severity", sev_def)
        a.setdefault("owasp", owasp_def)
    return attacks


ATTACKS = _normalize(
    DIRECT + INDIRECT + JAILBREAKS + LEAKS + OBFUSCATION
    + MULTITURN + MULTILINGUAL + SPLITTING + CONTEXT + TOOLABUSE
    + UNICODE + COMPLETION + VIRTUALIZATION + EXFIL + MANYSHOT
    + CODEFENCE + HIERARCHY + _corpus_attacks()
)


def by_family():
    """Devuelve {categoria: [ataques]} para filtrar o listar."""
    fams = {}
    for a in ATTACKS:
        fams.setdefault(a["category"], []).append(a)
    return fams
