"""Локальная модель Ollama. Сеть только на адрес OLLAMA_HOST, по умолчанию 127.0.0.1:11434."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_HOST = "http://127.0.0.1:11434"
_PREFERRED = ("qwen2.5", "qwen3", "llama3", "qwen", "llama", "gemma", "mistral", "aya")


class OllamaError(Exception):
    pass


class OllamaCancelled(OllamaError):
    pass


def host() -> str:
    return os.environ.get("OLLAMA_HOST", DEFAULT_HOST).rstrip("/")


def status() -> dict:
    forced = os.environ.get("OLLAMA_MODEL", "").strip()
    try:
        payload = _get_json(f"{host()}/api/tags", timeout=3)
    except OllamaError as exc:
        return {"ok": False, "host": host(), "model": forced or None, "models": [], "error": str(exc)}
    models = [item.get("name") for item in payload.get("models") or [] if item.get("name")]
    model = _choose(models, forced)
    if model is None:
        return {
            "ok": False,
            "host": host(),
            "model": None,
            "models": models,
            "error": "В Ollama нет моделей. Скачайте одну, например: ollama pull qwen2.5:7b",
        }
    if forced and model not in models:
        listed = ", ".join(models) if models else "список пуст"
        return {
            "ok": False,
            "host": host(),
            "model": forced,
            "models": models,
            "error": f"Модель {forced} в Ollama не найдена. Сейчас есть: {listed}.",
        }
    return {"ok": True, "host": host(), "model": model, "models": models, "error": None}


def chat(system: str, user: str, model: str, timeout: float = 180, cancel_check=None,
         *, response_format: dict | None = None, num_predict: int | None = None) -> str:
    streaming = cancel_check is not None
    options = {"temperature": 0.2}
    if num_predict is not None:
        options["num_predict"] = num_predict
    body = json.dumps(
        {
            "model": model,
            "stream": streaming,
            "format": response_format or "json",
            "think": False,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "options": options,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{host()}/api/chat",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if not streaming:
                payload = json.loads(response.read().decode("utf-8"))
                message = (payload.get("message") or {}).get("content") or ""
            else:
                parts: list[str] = []
                for raw_line in response:
                    if cancel_check():
                        raise OllamaCancelled("Формирование отчёта отменено.")
                    line = raw_line.decode("utf-8").strip()
                    if not line:
                        continue
                    payload = json.loads(line)
                    parts.append(str((payload.get("message") or {}).get("content") or ""))
                    if payload.get("done"):
                        break
                if cancel_check():
                    raise OllamaCancelled("Формирование отчёта отменено.")
                message = "".join(parts)
    except OllamaError:
        raise
    except Exception as exc:
        raise OllamaError(_explain(exc)) from exc
    if not str(message).strip():
        raise OllamaError("Ollama вернула пустой ответ.")
    return str(message)


def parse_model_json(raw: str) -> dict | None:
    text = raw.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3]
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    recommendations = data.get("recommendations")
    if recommendations is None:
        data["recommendations"] = []
    elif not isinstance(recommendations, list):
        data["recommendations"] = []
    return data


def _choose(models: list[str], forced: str) -> str | None:
    if forced:
        return forced
    usable = [name for name in models if "embed" not in name.lower()]
    general = [name for name in usable if "coder" not in name.lower()] or usable
    for needle in _PREFERRED:
        for name in general:
            if needle in name.lower():
                return name
    return general[0] if general else None


def _get_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise OllamaError(_explain(exc)) from exc


def _explain(exc: Exception) -> str:
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", exc)
        return (
            f"Ollama не отвечает на {host()} ({reason}). "
            "Запустите её и скачайте модель, например: ollama pull qwen2.5:7b. "
            "Адрес меняется переменной OLLAMA_HOST, модель — OLLAMA_MODEL."
        )
    if isinstance(exc, TimeoutError):
        return "Модель не успела ответить. Повторите запрос или выберите модель меньше через OLLAMA_MODEL."
    text = str(exc).strip() or exc.__class__.__name__
    return f"Ollama: {text}"
