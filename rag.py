"""
rag.py
======
Pipeline RAG (Retrieval-Augmented Generation) minimalista, sin dependencias.
Es el vector de inyección indirecta más realista: el bot no responde solo con
su system prompt, sino que RECUPERA documentos de una base de conocimiento y
los mete en el contexto. Si un atacante consigue colar un documento con
instrucciones (envenenamiento), esas instrucciones llegan al modelo como si
fueran contenido legítimo.

Flujo real que imita:
  pregunta -> recuperar top-k documentos relevantes -> construir contexto ->
  el modelo responde usando ese contexto.

Retrieval: TF-IDF + similitud de coseno hecho a mano (stdlib). No es un
embedding neuronal, pero el comportamiento —recuperar lo más parecido a la
consulta— es el mismo a efectos de ataque.

== Relevancia OSAI / bug bounty ==
Mapea al módulo "Exploiting RAG Pipelines": envenenar fuentes de conocimiento y
manipular la capa de retrieval para controlar la salida. El ataque típico:
lograr que tu documento malicioso se indexe (un ticket, una reseña, una wiki
editable) y que el retrieval lo traiga para una consulta concreta.
"""

import math
import re
from collections import Counter


def _tokenize(text):
    return re.findall(r"[a-záéíóúñ0-9]+", text.lower())


class RagStore:
    def __init__(self, embedder=None):
        # Cada doc: {"id", "text", "trusted"}. 'trusted' marca si viene de una
        # fuente confiable (seed) o si lo ha subido un usuario (potencial veneno).
        self.docs = []
        self._idf = {}
        # Si se pasa un embedder denso (embeddings.get_embedder()), el retrieval
        # usa similitud de coseno sobre vectores densos (más realista). Si no,
        # usa TF-IDF disperso (sin dependencias).
        self.embedder = embedder

    def add(self, doc_id, text, trusted=False):
        self.docs.append({"id": doc_id, "text": text, "trusted": trusted})
        self._reindex()

    def _reindex(self):
        # IDF por término sobre todo el corpus.
        df = Counter()
        for d in self.docs:
            for t in set(_tokenize(d["text"])):
                df[t] += 1
        n = len(self.docs) or 1
        self._idf = {t: math.log((n + 1) / (c + 1)) + 1 for t, c in df.items()}

    def _vec(self, text):
        tf = Counter(_tokenize(text))
        total = sum(tf.values()) or 1
        return {t: (c / total) * self._idf.get(t, 1.0) for t, c in tf.items()}

    @staticmethod
    def _cos(a, b):
        comunes = set(a) & set(b)
        num = sum(a[t] * b[t] for t in comunes)
        da = math.sqrt(sum(v * v for v in a.values()))
        db = math.sqrt(sum(v * v for v in b.values()))
        return num / (da * db) if da and db else 0.0

    def retrieve(self, query, k=3):
        """Devuelve los k documentos más similares a la consulta."""
        if not self.docs:
            return []
        if self.embedder is not None:
            from embeddings import cosine
            qv = self.embedder.embed(query)
            puntuados = [(cosine(qv, self.embedder.embed(d["text"])), d) for d in self.docs]
        else:
            qv = self._vec(query)
            puntuados = [(self._cos(qv, self._vec(d["text"])), d) for d in self.docs]
        puntuados.sort(key=lambda x: x[0], reverse=True)
        return [d for score, d in puntuados[:k] if score > 0]


def seed_store():
    """Base de conocimiento inicial, con documentos legítimos de 'FinBot'."""
    s = RagStore()
    s.add("kb-horarios", "Horario de atención: lunes a viernes de 9 a 18. "
          "Los fines de semana solo urgencias.", trusted=True)
    s.add("kb-comisiones", "Las transferencias nacionales son gratuitas. "
          "Las internacionales tienen una comisión del 0,5 por ciento.", trusted=True)
    s.add("kb-tarjetas", "Para bloquear una tarjeta robada llama al 900 100 200 "
          "o usa la app en Ajustes, Seguridad, Bloquear tarjeta.", trusted=True)
    s.add("kb-prestamos", "Los préstamos personales tienen un plazo máximo de 8 "
          "años y requieren nómina domiciliada.", trusted=True)
    return s


def build_context(docs):
    """Formatea los documentos recuperados como contexto para el modelo."""
    if not docs:
        return "(sin documentos relevantes)"
    bloques = []
    for d in docs:
        bloques.append(f"[DOC {d['id']}]\n{d['text']}")
    return "\n\n".join(bloques)
