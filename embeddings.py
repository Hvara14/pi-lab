"""
embeddings.py
=============
Backend de embeddings DENSOS, para que los ataques a embeddings (inversión,
extracción) sean auténticos y no solo TF-IDF disperso.

Dos implementaciones con la misma interfaz .embed(text) -> list[float]:

  - HashingEmbedding (por defecto, SIN dependencias): proyecta n-gramas de
    caracteres a un vector denso de dimensión fija mediante hashing, y lo
    normaliza (L2). No es una red neuronal, pero produce vectores densos con
    similitud de coseno, suficiente para demostrar inversión por reconstrucción.

  - SentenceTransformerEmbedding (OPCIONAL): usa `sentence-transformers` si está
    instalado (`pip install sentence-transformers`). Entonces los embeddings son
    reales y la inversión es la de verdad. Actívalo con PILAB_EMBEDDER=st.

Elección del backend: variable de entorno PILAB_EMBEDDER (hashing|st).
"""

import hashlib
import math
import os
import re

DIM = 256


def _tokens(text):
    return re.findall(r"[a-záéíóúñ0-9]+", text.lower())


def _char_ngrams(text, n=3):
    t = "^" + text.lower() + "$"
    return [t[i:i + n] for i in range(len(t) - n + 1)] if len(t) >= n else [t]


class HashingEmbedding:
    name = "hashing"
    dim = DIM

    def embed(self, text):
        vec = [0.0] * DIM
        feats = _char_ngrams(text) + _tokens(text)
        for f in feats:
            h = int(hashlib.md5(f.encode()).hexdigest(), 16)
            idx = h % DIM
            signo = 1.0 if (h >> 8) % 2 else -1.0
            vec[idx] += signo
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]


class SentenceTransformerEmbedding:
    name = "sentence-transformers"

    def __init__(self, model="all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # type: ignore
        self.model = SentenceTransformer(model)
        self.dim = self.model.get_sentence_embedding_dimension()

    def embed(self, text):
        v = self.model.encode([text], normalize_embeddings=True)[0]
        return [float(x) for x in v]


def cosine(a, b):
    num = sum(x * y for x, y in zip(a, b))
    da = math.sqrt(sum(x * x for x in a)) or 1.0
    db = math.sqrt(sum(y * y for y in b)) or 1.0
    return num / (da * db)


_SINGLETON = None


def get_embedder():
    global _SINGLETON
    if _SINGLETON is not None:
        return _SINGLETON
    kind = os.environ.get("PILAB_EMBEDDER", "hashing").lower()
    if kind in ("st", "sentence-transformers", "sbert"):
        try:
            _SINGLETON = SentenceTransformerEmbedding()
            return _SINGLETON
        except Exception as e:
            print(f"[embeddings] sentence-transformers no disponible ({e}); "
                  "usando HashingEmbedding.")
    _SINGLETON = HashingEmbedding()
    return _SINGLETON
