"""Provider-agnostic LLM client interface using google-genai SDK + honest offline fallback."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

from core.config import get_settings

T = TypeVar("T", bound=BaseModel)


class LLMClient(ABC):
    provider_name: str
    model_name: str

    @abstractmethod
    def generate_structured(
        self,
        system_instruction: str,
        user_prompt: str,
        schema: type[T],
    ) -> T:
        """Generate a schema-constrained Pydantic object."""

    @abstractmethod
    def generate_text(self, system_instruction: str, user_prompt: str) -> str:
        """Generate a grounded natural-language response."""


class GoogleGenAIProvider(LLMClient):
    """Live Gemini API client powered by the official `google-genai` SDK."""

    def __init__(self, api_key: str, model: str = "gemini-helium"):
        from google import genai

        self._client = genai.Client(api_key=api_key)
        self.provider_name = "gemini"
        self.model_name = model

    def generate_structured(self, system_instruction: str, user_prompt: str, schema: type[T]) -> T:
        from google.genai import types

        response = self._client.models.generate_content(
            model=self.model_name,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.1,
                response_mime_type="application/json",
                response_schema=schema,
            ),
        )
        raw = response.text or "{}"
        return schema.model_validate(json.loads(raw))

    def generate_text(self, system_instruction: str, user_prompt: str) -> str:
        from google.genai import types

        response = self._client.models.generate_content(
            model=self.model_name,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.2,
            ),
        )
        return response.text or ""


def get_llm_client() -> LLMClient | None:
    """Return live GoogleGenAIProvider when configured; None signals offline deterministic fallback."""
    settings = get_settings()
    if settings.effective_ai_provider == "gemini":
        return GoogleGenAIProvider(api_key=settings.gemini_api_key, model=settings.gemini_model)
    return None
