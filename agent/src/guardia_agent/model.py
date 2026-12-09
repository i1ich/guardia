"""The real chat model for classify and hypothesize (T9/T10).

Provider: OpenRouter, through its OpenAI-compatible endpoint (operator
decision 2026-12-08, replacing "Anthropic API directly" of 2026-10-06; the same
transport LeaseLens uses). The model id comes from SSM `/guardia/model` in
OpenRouter form (`anthropic/claude-sonnet-5`). The API key comes from SSM
SecureString `/guardia/openrouter-api-key`, placed by the operator; it is read
once per process and never logged or put into graph state.

Spend guards: a per-call `max_tokens` (with a capped reasoning share) plus the per-incident token budget
enforced in investigate.py. A hard limit on the key is set at OpenRouter
(per-key credit limit); code cannot enforce it.
"""

from __future__ import annotations

import boto3

REGION = "sa-east-1"
MODEL_PARAM = "/guardia/model"
API_KEY_PARAM = "/guardia/openrouter-api-key"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
MAX_TOKENS_PER_CALL = 6000
# Extended reasoning shares max_tokens with the answer. Unbounded, it used all 4000 tokens on
# 3 of 5 incidents (2026-12-08) and the structured answer never arrived; capped, the answer
# always keeps at least MAX_TOKENS_PER_CALL - REASONING_TOKENS_PER_CALL tokens.
REASONING_TOKENS_PER_CALL = 2000
REQUEST_TIMEOUT_SECONDS = 60


class ModelNotConfigured(RuntimeError):
    """The API key (or model id) is not in SSM yet."""


def _ssm_value(ssm, name: str, decrypt: bool = False) -> str:
    try:
        return ssm.get_parameter(Name=name, WithDecryption=decrypt)["Parameter"]["Value"]
    except ssm.exceptions.ParameterNotFound as exc:
        raise ModelNotConfigured(f"SSM parameter {name} not found") from exc


def build_chat_model(ssm=None):
    """Returns a chat model bound to no tools. Raises ModelNotConfigured if SSM lacks the key."""
    from langchain_openai import ChatOpenAI

    ssm = ssm or boto3.client("ssm", region_name=REGION)
    return ChatOpenAI(
        model=_ssm_value(ssm, MODEL_PARAM),
        api_key=_ssm_value(ssm, API_KEY_PARAM, decrypt=True),
        base_url=OPENROUTER_BASE_URL,
        max_tokens=MAX_TOKENS_PER_CALL,
        extra_body={"reasoning": {"max_tokens": REASONING_TOKENS_PER_CALL}},
        timeout=REQUEST_TIMEOUT_SECONDS,
        temperature=0,
        max_retries=2,
    )
