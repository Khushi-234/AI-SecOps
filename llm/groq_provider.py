# pyrefly: ignore [missing-import]
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence

from llm.base_provider import BaseLLMProvider, sanitize_provider_messages


class GroqProvider(BaseLLMProvider):
    """
    Groq implementation of the LLM Provider.
    Supports legacy `generate_response()` and native multi-role `generate_messages()`.
    """

    def __init__(self, client: Any | None = None) -> None:
        if client is not None:
            self.client = client
        else:
            from groq import Groq
            from config.settings import settings

            self.client = Groq(api_key=settings.GROQ_API_KEY)

    def _completion_params(self) -> Dict[str, Any]:
        try:
            from config.settings import settings

            return {
                "model": settings.MODEL_NAME,
                "temperature": settings.TEMPERATURE,
                "max_completion_tokens": settings.MAX_TOKENS,
            }
        except Exception:
            return {
                "model": "llama-3.3-70b-versatile",
                "temperature": 0.2,
                "max_completion_tokens": 2048,
            }

    def generate_response(self, prompt: str) -> str:
        params = self._completion_params()
        completion = self.client.chat.completions.create(
            model=params["model"],
            temperature=params["temperature"],
            max_completion_tokens=params["max_completion_tokens"],
            messages=[
                {
                    "role": "user",
                    "content": prompt,
                }
            ],
        )
        return completion.choices[0].message.content

    def generate_messages(self, messages: Sequence[Mapping[str, Any]]) -> str:
        """
        Dispatches native role-separated messages to Groq chat completions.
        Untrusted/unverified content is strictly prevented from taking `system`
        or `developer` roles.
        """
        validated = sanitize_provider_messages(messages)
        api_messages: List[Dict[str, Any]] = []
        for msg in validated:
            role = msg["role"]
            content = msg["content"]
            api_role = "system" if role == "developer" else role
            api_content = f"[Developer Directive]\n{content}" if role == "developer" else content
            payload: Dict[str, Any] = {"role": api_role, "content": api_content}
            if "tool_call_id" in msg:
                payload["tool_call_id"] = msg["tool_call_id"]
            api_messages.append(payload)

        params = self._completion_params()
        completion = self.client.chat.completions.create(
            model=params["model"],
            temperature=params["temperature"],
            max_completion_tokens=params["max_completion_tokens"],
            messages=api_messages,
        )
        return completion.choices[0].message.content
