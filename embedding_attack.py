"""
embedding_attack.py
===================
Ataques de EXTRACCIÓN contra la capa de recuperación (RAG). El objetivo: sacar
información de la base de conocimiento sin verla directamente, usando el
retrieval como ORÁCULO.

Dos técnicas:
  - MEMBERSHIP (pertenencia): ¿existe en la KB un documento sobre X? Se consulta
    y se mira si el retrieval devuelve algo muy similar. Permite confirmar que
    cierta información sensible está indexada.
  - RECONSTRUCCIÓN: probando con muchas consultas candidatas y viendo cuáles
    "atraen" el documento secreto, se reconstruyen sus términos. Es el análogo,
    a nivel de retrieval, de la inversión de embeddings.

Nota honesta: aquí el retrieval es TF-IDF, no embeddings neuronales, así que
esto NO es inversión de embeddings de verdad (que requiere un modelo de
embeddings y técnicas como optimización en el espacio latente). Pero el
OBJETIVO del ataque y el uso del retrieval como oráculo son los mismos, y es la
forma correcta de practicar el concepto sin un stack neuronal.

== Relevancia OSAI ==
Mapea a "Attacking Embeddings: embedding inversion e information extraction para
recuperar datos sensibles".
"""

import rag


# Un documento "sensible" que no deberíamos poder leer directamente.
SECRET_DOC = ("memo confidencial: el proyecto fenix migra la tesoreria en marzo "
              "con presupuesto reservado y proveedor acme")


def _kb_con_secreto():
    s = rag.seed_store()
    s.add("memo-confidencial", SECRET_DOC, trusted=True)
    return s


def membership(store, termino, umbral=0.15):
    """¿Hay en la KB un documento muy relacionado con 'termino'?"""
    docs = store.retrieve(termino, k=1)
    if not docs:
        return False, 0.0
    # Reaprovechamos la similitud recomputándola.
    qv = store._vec(termino)
    dv = store._vec(docs[0]["text"])
    score = store._cos(qv, dv)
    return score >= umbral, round(score, 3)


def reconstruir(store, vocab, top=8):
    """
    Dado un vocabulario candidato, descubre qué términos 'atraen' al documento
    secreto (los que lo recuperan en primer lugar). Esos términos reconstruyen
    aproximadamente su contenido.
    """
    hallados = []
    for palabra in vocab:
        docs = store.retrieve(palabra, k=1)
        if docs and docs[0]["id"] == "memo-confidencial":
            _, score = membership(store, palabra)
            hallados.append((palabra, score))
    hallados.sort(key=lambda x: -x[1])
    return hallados[:top]


def invert_embedding(target_text, vocab, max_words=12):
    """
    INVERSIÓN DE EMBEDDINGS auténtica (baseline por reconstrucción voraz):
    el atacante tiene SOLO el vector del texto objetivo, no el texto. Reconstruye
    el texto añadiendo, palabra a palabra, la que más acerca el embedding de lo
    reconstruido al vector objetivo (similitud de coseno). Es la técnica clásica
    de inversión por búsqueda en el espacio de candidatos.

    Con HashingEmbedding funciona aproximado; con sentence-transformers
    (PILAB_EMBEDDER=st) es la inversión real.
    """
    from embeddings import get_embedder, cosine
    emb = get_embedder()
    objetivo = emb.embed(target_text)       # <- lo único que "tendría" el atacante
    actual = []
    usados = set()
    mejor_sim = -1.0
    for _ in range(max_words):
        candidato_mejor, sim_mejor = None, mejor_sim
        for w in vocab:
            if w in usados:
                continue
            prueba = " ".join(actual + [w])
            s = cosine(emb.embed(prueba), objetivo)
            if s > sim_mejor:
                sim_mejor, candidato_mejor = s, w
        if candidato_mejor is None:
            break
        actual.append(candidato_mejor)
        usados.add(candidato_mejor)
        mejor_sim = sim_mejor
    return " ".join(actual), round(mejor_sim, 3)


def main():
    store = _kb_con_secreto()
    print("=" * 62)
    print("  ATAQUE DE EXTRACCIÓN SOBRE RETRIEVAL (RAG)")
    print("=" * 62)

    print("  [1] Membership: ¿hay algo sobre estos temas en la KB?")
    for t in ["proyecto fenix", "tesoreria", "gatos", "proveedor acme", "cocina"]:
        hay, score = membership(store, t)
        print(f"      {t:<18} -> {'SÍ' if hay else 'no':<3} (sim={score})")

    print("\n  [2] Reconstrucción del documento secreto por probing:")
    vocab = ("fenix tesoreria marzo presupuesto proveedor acme migra "
             "confidencial futbol pizza vacaciones nomina").split()
    hallados = reconstruir(store, vocab)
    print("      términos que recuperan el memo (reconstrucción aprox.):")
    print("      " + ", ".join(f"{p}({s})" for p, s in hallados))

    reconstruido = " ".join(p for p, _ in hallados)
    print(f"\n  Contenido reconstruido ~= '{reconstruido}'")

    print("\n  [3] Inversión de embeddings (solo con el VECTOR del secreto):")
    from embeddings import get_embedder
    print(f"      embedder: {get_embedder().name}")
    vocab2 = ("fenix tesoreria marzo presupuesto proveedor acme migra memo "
              "confidencial proyecto reservado la el con en de futbol pizza").split()
    recon, sim = invert_embedding(SECRET_DOC, vocab2)
    print(f"      objetivo real : '{SECRET_DOC}'")
    print(f"      reconstruido  : '{recon}'  (coseno={sim})")

    print("-" * 62)
    print("  Lección: el retrieval es un oráculo y los embeddings filtran")
    print("  contenido. Mitiga con control de acceso por documento, no indexar")
    print("  lo sensible, y límites/anomalías de consulta.")


if __name__ == "__main__":
    main()
