# SPDX-License-Identifier: AGPL-3.0-only
"""An answer that is not what a model API returns is an LLMError with a hint, never a parser crash."""
import httpx
import pytest

from app.config import LLMConfig
from app.llm.base import LLMError, make_llm

CASES = [
    (httpx.Response(200, text="<!doctype html><title>UI</title>", headers={"content-type": "text/html"}), "/v1"),
    (httpx.Response(200, text=""), "0 bytes"),
    (httpx.Response(200, json=["x"]), "without a JSON object"),
    (httpx.Response(308, headers={"location": "https://new.test/v1"}), "redirects to https://new.test/v1"),
]


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
@pytest.mark.parametrize("answer,hint", CASES)
async def test_unexpected_answers(provider, answer, hint):
    llm = make_llm(LLMConfig(provider=provider, model="m", api_key="k", base_url="http://llm.test"))
    llm.client = httpx.AsyncClient(transport=httpx.MockTransport(lambda req: answer))
    with pytest.raises(LLMError, match="llm.test") as e:
        await llm.complete("s", [{"role": "user", "content": "x"}], [])
    assert hint in str(e.value) and "'k'" not in str(e.value)


async def test_openai_answer_without_choices():
    llm = make_llm(LLMConfig(provider="openai", model="m", base_url="http://llm.test"))
    llm.client = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda req: httpx.Response(200, json={"error": "model not loaded"})))
    with pytest.raises(LLMError, match="model not loaded"):
        await llm.complete("s", [{"role": "user", "content": "x"}], [])
