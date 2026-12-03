import os
import logging
import threading
import hashlib
from pathlib import Path
from functools import lru_cache
from django.conf import settings
from langchain_community.vectorstores import Chroma
from langchain_community.embeddings import HuggingFaceEmbeddings

logger = logging.getLogger(__name__)


class RAGService:
    def __init__(self):
        self.embeddings = HuggingFaceEmbeddings(
            model_name=os.environ.get(
                "AI_EMBEDDING_MODEL",
                "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
            )
        )
        self.persist_directory = os.environ.get("AI_VECTOR_DIR", "/app/data/vector_db")
        self.vector_db = Chroma(
            persist_directory=self.persist_directory, embedding_function=self.embeddings
        )
        if not self.vector_db._collection.count():
            from langchain_text_splitters import RecursiveCharacterTextSplitter

            splitter = RecursiveCharacterTextSplitter(chunk_size=900, chunk_overlap=120)
            documents = Path(settings.BASE_DIR) / "documents"
            for source in sorted(documents.glob("*.txt")):
                chunks = splitter.split_text(source.read_text(encoding="utf-8"))
                identifiers = [
                    hashlib.sha256((source.name + str(index) + text).encode()).hexdigest()
                    for index, text in enumerate(chunks)
                ]
                self.vector_db.add_texts(
                    chunks,
                    metadatas=[{"source": source.name}] * len(chunks),
                    ids=identifiers,
                )

    @lru_cache(maxsize=128)
    def get_context(self, query, k=7):
        try:
            search_query = query
            q_low = query.lower()
            if "usb" in q_low and "biçim" in q_low:
                search_query += " Pardus USB Biçimlendirici silme format"
            if "java" in q_low:
                search_query += " Pardus Java Kurucu versiyon"
            if "disk" in q_low and "yaz" in q_low:
                search_query += " Pardus Disk Kalıbı Yazıcı iso"
            if "yama" in q_low or "patch" in q_low:
                search_query += " AI Merkezi Yama Önceliklendirme cve"
            logger.info("RAG araması başladı.")
            fetch_k = max(k * 3, 10)
            docs = self.vector_db.max_marginal_relevance_search(
                search_query, k=k, fetch_k=fetch_k, lambda_mult=0.6
            )
            if not docs:
                return ""
            context = "\n\n--- KAYNAK BİLGİ ---\n\n".join([doc.page_content for doc in docs])
            logger.info(f" RAG Taraması Bitti. Bulunan belge sayısı: {len(docs)}")
            return context
        except Exception as e:
            logger.info(f" RAG Arama Hatası: {str(e)}")
            return ""


_rag_instance = None
_rag_lock = threading.Lock()


def get_rag_service():
    global _rag_instance
    if _rag_instance is None:
        with _rag_lock:
            if _rag_instance is None:
                _rag_instance = RAGService()
    return _rag_instance
