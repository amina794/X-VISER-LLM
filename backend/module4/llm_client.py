"""
Module 4: LLM-Enhanced Patch Generation - Local LLM Client
Talks to a local Ollama server (default model: qwen2.5-coder:7b).

Cross-platform / no hardcoded paths: everything below is overridable via
env vars (OLLAMA_BASE_URL, OLLAMA_MODEL) so this works the same on the
dev machine, a teammate's machine, or a demo VM.
"""
import os
import requests

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b")
OLLAMA_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "180"))


class LLMUnavailableError(Exception):
    """Raised when Ollama isn't running / model isn't pulled."""
    pass


class LLMGenerationError(Exception):
    """Raised when Ollama is reachable but generation itself failed."""
    pass


class OllamaClient:
    """Thin wrapper around Ollama's local HTTP API."""

    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL,
                 timeout: int = OLLAMA_TIMEOUT):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def is_available(self) -> bool:
        """Checks Ollama is running AND the configured model is pulled."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=5)
            if resp.status_code != 200:
                return False
            tags = [m.get("name", "") for m in resp.json().get("models", [])]
            # Ollama tags look like 'qwen2.5-coder:7b' - match on the
            # configured model name (with or without an explicit tag).
            return any(t == self.model or t.startswith(self.model.split(":")[0] + ":") for t in tags)
        except requests.RequestException:
            return False

    def generate(self, prompt: str, temperature: float = 0.3, max_tokens: int = 900) -> str:
        """
        Sends a single completion request to Ollama. Raises
        LLMUnavailableError / LLMGenerationError on failure instead of
        silently returning a fabricated result - callers must handle
        these explicitly rather than getting a fake "success".
        """
        try:
            resp = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": temperature,
                        "num_predict": max_tokens,
                    },
                },
                timeout=self.timeout,
            )
        except requests.ConnectionError:
            raise LLMUnavailableError(
                f"Could not reach Ollama at {self.base_url}. Is 'ollama serve' / the Ollama app running?"
            )
        except requests.Timeout:
            raise LLMGenerationError(
                f"Ollama did not respond within {self.timeout}s. The model may still be loading - try again."
            )

        if resp.status_code == 404:
            raise LLMUnavailableError(
                f"Model '{self.model}' not found on Ollama. Run: ollama pull {self.model}"
            )
        if resp.status_code != 200:
            raise LLMGenerationError(f"Ollama returned HTTP {resp.status_code}: {resp.text[:300]}")

        data = resp.json()
        text = data.get("response", "")
        if not text.strip():
            raise LLMGenerationError("Ollama returned an empty response.")
        return text
