"""llm.fallback: the second model continues the round, and the reader is told."""
import pytest
from pydantic import ValidationError

from app.config import LLMConfig
from app.llm.base import LLMError, LLMResponse, make_llm
from app.llm.fallback import PAUSE, FallbackLLM


class Model:
    name = "openai"

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    async def complete(self, system, messages, tools, force_tool=None):
        self.calls.append((len(messages), force_tool))
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(a, Exception):
            raise a
        return LLMResponse(text=a)


CFG = LLMConfig(provider="openai", model="second", base_url="http://b.test")


async def test_takes_over_then_returns_to_the_first(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("app.llm.fallback.time.monotonic", lambda: clock[0])
    a, b = Model("one", LLMError("LLM 402: Insufficient Balance"), "back"), Model("two")
    llm = FallbackLLM(a, CFG, lambda cfg: b)
    assert (await llm.complete("s", [{}], [])).fallback is None and b.calls == []
    r = await llm.complete("s", [{}, {}], [], force_tool="submit_report")
    assert r.text == "two" and r.fallback["model"] == "second" and "402" in r.fallback["reason"]
    assert b.calls == [(2, "submit_report")]                       # the same request, nothing lost
    await llm.complete("s", [{}], [])
    assert len(a.calls) == 2                                        # not asked again during the pause
    clock[0] += PAUSE + 1
    assert (await llm.complete("s", [{}], [])).text == "back"


async def test_both_fail_names_both():
    llm = FallbackLLM(Model(LLMError("LLM 402")), CFG, lambda cfg: Model(LLMError("LLM 401")))
    with pytest.raises(LLMError, match="402.*openai second failed too.*401"):
        await llm.complete("s", [], [])


def test_config():
    assert LLMConfig(model="m", fallback={"provider": "openai", "model": ""}).fallback is None
    with pytest.raises(ValidationError, match="one more model"):
        LLMConfig(model="m", fallback={"model": "x", "fallback": {"model": "y"}})
    first = {"provider": "openai", "model": "m"}
    assert isinstance(make_llm(LLMConfig(**first, fallback={"provider": "openai", "model": ""} | {"model": "z"})), FallbackLLM)
    assert not isinstance(make_llm(LLMConfig(**first)), FallbackLLM)


def test_env_variables(monkeypatch):
    from app.config.loaders import llm_from_env
    monkeypatch.setenv("LLM_FALLBACK_MODEL", "qwen3:14b")
    monkeypatch.setenv("LLM_FALLBACK_BASE_URL", "http://ollama:11434/v1")
    f = LLMConfig(**llm_from_env()).fallback
    assert f and f.provider == "openai" and f.base_url == "http://ollama:11434/v1"


async def test_round_records_the_fallback(monkeypatch):
    from app.connections import _ai
    from app.notify import summary_lines
    run = {"status": "done", "finished_at": "2026-12-24T10:00:00Z",
           "agent": {"fallback": {"provider": "openai", "model": "second", "reason": "LLM 402"}}}
    assert _ai({}, [run])["state"] == "bad" and any("second" in x for x in summary_lines(run, "en", 0, str))
