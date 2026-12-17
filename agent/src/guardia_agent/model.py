"""The real chat model for classify and hypothesize (T9/T10).

The provider is chosen by SSM `/guardia/model-provider` (`openrouter` if the
parameter is absent). Both are OpenAI-compatible endpoints; what differs is in
PROVIDERS: address, key parameter and how the answer and reasoning are bounded.
Adding a provider means adding one entry there and its key parameter to
MODEL_PARAMETERS in infrastructure/lib/graph-stack.ts. The model id comes from
SSM `/guardia/model`, in the chosen provider's form.

API keys are SSM SecureStrings placed by the operator; read once per process,
never logged or put into graph state.

Spend guards: a per-call token limit plus the per-incident token budget
enforced in investigate.py. Any hard limit is set at the provider.

StepFun (operator decision 2026-12-17) uses the Step Plan subscription address.
It reports no per-call cost, so incident records show cost 0 for it.
"""

from __future__ import annotations

import boto3

REGION = "sa-east-1"
MODEL_PARAM = "/guardia/model"
PROVIDER_PARAM = "/guardia/model-provider"
DEFAULT_PROVIDER = "openrouter"
MAX_TOKENS_PER_CALL = 6000
# Extended reasoning shares max_tokens with the answer. Unbounded, it used all 4000 tokens on
# 3 of 5 incidents (2026-12-08) and the structured answer never arrived; capped, the answer
# always keeps at least MAX_TOKENS_PER_CALL - REASONING_TOKENS_PER_CALL tokens.
REASONING_TOKENS_PER_CALL = 2000
# StepFun has no reasoning token cap, only an effort level, so it gets low effort and more room.
STEPFUN_MAX_TOKENS_PER_CALL = 12000
REQUEST_TIMEOUT_SECONDS = 60

PROVIDERS = {
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "api_key_param": "/guardia/openrouter-api-key",
        "options": {
            "max_tokens": MAX_TOKENS_PER_CALL,
            "extra_body": {"reasoning": {"max_tokens": REASONING_TOKENS_PER_CALL}},
        },
    },
    "stepfun": {
        "base_url": "https://api.stepfun.ai/step_plan/v1",
        "api_key_param": "/guardia/stepfun-api-key",
        # max_tokens goes in the body: ChatOpenAI would rename it to max_completion_tokens,
        # which StepFun does not document.
        "options": {"extra_body": {"max_tokens": STEPFUN_MAX_TOKENS_PER_CALL, "reasoning_effort": "low"}},
    },
}


class ModelNotConfigured(RuntimeError):
    """The API key, model id or provider in SSM is missing or unknown."""


def _ssm_value(ssm, name: str, decrypt: bool = False) -> str:
    try:
        return ssm.get_parameter(Name=name, WithDecryption=decrypt)["Parameter"]["Value"]
    except ssm.exceptions.ParameterNotFound as exc:
        raise ModelNotConfigured(f"SSM parameter {name} not found") from exc


def _provider(ssm) -> dict:
    try:
        name = ssm.get_parameter(Name=PROVIDER_PARAM)["Parameter"]["Value"]
    except ssm.exceptions.ParameterNotFound:
        name = DEFAULT_PROVIDER
    if name not in PROVIDERS:
        raise ModelNotConfigured(f"SSM parameter {PROVIDER_PARAM} names unknown provider {name!r}")
    return PROVIDERS[name]


def build_chat_model(ssm=None):
    """Returns a chat model bound to no tools. Raises ModelNotConfigured if SSM lacks the key."""
    from langchain_openai import ChatOpenAI

    ssm = ssm or boto3.client("ssm", region_name=REGION)
    provider = _provider(ssm)
    return ChatOpenAI(
        model=_ssm_value(ssm, MODEL_PARAM),
        api_key=_ssm_value(ssm, provider["api_key_param"], decrypt=True),
        base_url=provider["base_url"],
        timeout=REQUEST_TIMEOUT_SECONDS,
        temperature=0,
        max_retries=2,
        **provider["options"],
    )
