"""Embedding generator using google-genai gemini-embedding-2 with deterministic local fallback."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Sequence

from core.config import get_settings

TOKEN_RE = re.compile(r"[a-z0-9._-]+")


def _local_deterministic_embedding(text: str, dim: int) -> list[float]:
    """Deterministic hashed feature projection for offline/CI tests when no API key is set."""
    vec = [0.0] * dim
    tokens = TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        weight = 1.5 if any(ch.isdigit() for ch in tok) or tok.startswith("cis-") else 1.0
        vec[idx] += sign * weight
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def embed_texts(texts: Sequence[str]) -> tuple[list[list[float]], str]:
    """Return `(embeddings, provider_label)` using Gemini when configured, else offline projection."""
    settings = get_settings()
    dim = settings.embedding_dim

    if settings.effective_ai_provider == "gemini":
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=settings.gemini_api_key)
        response = client.models.embed_content(
            model=settings.gemini_embedding_model,
            contents=list(texts),
            config=types.EmbedContentConfig(output_dimensionality=dim),
        )
        return [list(e.values) for e in response.embeddings], f"gemini:{settings.gemini_embedding_model}"

    return [_local_deterministic_embedding(t, dim) for t in texts], "offline_hash_projection"


def embed_query(text: str) -> tuple[list[float], str]:
    vectors, provider = embed_texts([text])
    return vectors[0], provider
