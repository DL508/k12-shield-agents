"""Minimal OpenAI-compatible chat client for *self-hosted* LLMs.

Works with Ollama (`/v1`), vLLM, LM Studio, llama.cpp server, text-generation-
webui, or any endpoint that speaks the OpenAI chat-completions schema. Uses only
the standard library so the core has no hard dependency and nothing leaves your
network unless you point it at a remote endpoint.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Dict, List, Optional


class LLMClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = 60.0,
    ):
        # Defaults target a local Ollama instance.
        self.base_url = (base_url or os.getenv("ATD_LLM_BASE_URL", "http://localhost:11434/v1")).rstrip("/")
        self.model = model or os.getenv("ATD_LLM_MODEL", "llama3.1:8b")
        self.api_key = api_key or os.getenv("ATD_LLM_API_KEY", "not-needed")
        self.timeout = timeout

    def available(self) -> bool:
        """Cheap reachability check so callers can fall back gracefully."""
        try:
            req = urllib.request.Request(self.base_url + "/models", headers=self._headers())
            urllib.request.urlopen(req, timeout=3.0)
            return True
        except Exception:
            return False

    def chat(self, messages: List[Dict[str, str]], temperature: float = 0.1, max_tokens: int = 800) -> str:
        payload = json.dumps({
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=payload,
            headers=self._headers(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]

    def _headers(self) -> Dict[str, str]:
        return {"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"}
