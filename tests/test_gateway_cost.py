"""Gateway spend ledger: cached input tokens are priced at the provider's cached rate (ask-live-100 r2, 2026-12-19).

The first live Ask run cost $0.1435 by OpenAI's own usage, but the ledger booked $0.4256 because every prompt token was
priced at the full input rate, though most of Ask's repeated prompt was served from OpenAI's prompt cache.
"""

import pytest

from sealbox.gateway.server import CACHED_INPUT_PRICES, PRICES, cost_usd


def test_no_cache_details_prices_as_before():
    assert cost_usd("gpt-4.1-mini", {"prompt_tokens": 1_000_000, "completion_tokens": 0}, "text") == pytest.approx(0.40)
    assert cost_usd("gpt-4o-mini", {"prompt_tokens": 1000, "completion_tokens": 100}, "text") == pytest.approx(
        (1000 * 0.15 + 100 * 0.60) / 1e6
    )


def test_cached_prompt_tokens_use_the_cached_rate_chat_completions_shape():
    usage = {"prompt_tokens": 10_000, "completion_tokens": 200, "prompt_tokens_details": {"cached_tokens": 8_000}}
    # 2,000 fresh x $0.40/M + 8,000 cached x $0.10/M + 200 out x $1.60/M
    assert cost_usd("gpt-4.1-mini-2025-04-14", usage, "text") == pytest.approx((2000 * 0.40 + 8000 * 0.10 + 200 * 1.60) / 1e6)


def test_cached_input_tokens_responses_api_shape():
    usage = {"input_tokens": 4_000, "output_tokens": 0, "input_tokens_details": {"cached_tokens": 4_000}}
    assert cost_usd("gpt-4o-mini", usage, "text") == pytest.approx(4000 * 0.075 / 1e6)


def test_bad_or_oversized_cached_counts_never_lower_the_cost_below_cached_rate_or_go_negative():
    big = {"prompt_tokens": 100, "completion_tokens": 0, "prompt_tokens_details": {"cached_tokens": 500}}
    assert cost_usd("gpt-4.1-mini", big, "text") == pytest.approx(100 * 0.10 / 1e6)  # capped at prompt_tokens
    junk = {"prompt_tokens": 100, "completion_tokens": 0, "prompt_tokens_details": {"cached_tokens": "x"}}
    assert cost_usd("gpt-4.1-mini", junk, "text") == pytest.approx(100 * 0.40 / 1e6)  # unreadable -> full price
    neg = {"prompt_tokens": 100, "completion_tokens": 0, "prompt_tokens_details": {"cached_tokens": -50}}
    assert cost_usd("gpt-4.1-mini", neg, "text") == pytest.approx(100 * 0.40 / 1e6)


def test_unknown_model_and_jev_keep_full_price():
    usage = {"prompt_tokens": 1000, "completion_tokens": 0, "prompt_tokens_details": {"cached_tokens": 1000}}
    assert cost_usd("some-new-model", usage, "text") == pytest.approx(1000 * PRICES["gpt-4o"][0] / 1e6)
    assert cost_usd("jev", usage, "jev") == pytest.approx(1000 * PRICES["jev"][0] / 1e6)


def test_every_cached_rate_is_at_most_the_full_rate():
    for k, v in CACHED_INPUT_PRICES.items():
        assert k in PRICES and 0 < v <= PRICES[k][0]


def test_first_live_ask_run_shape_books_near_openai_usage():
    # 240 calls, ~4,000 prompt tokens each with ~3,300 cached, ~120 out (rounded shape of the 19 Dec run)
    usage = {"prompt_tokens": 4000, "completion_tokens": 120, "prompt_tokens_details": {"cached_tokens": 3300}}
    full = 240 * (4000 * 0.40 + 120 * 1.60) / 1e6
    fair = 240 * cost_usd("gpt-4.1-mini", usage, "text")
    assert fair < full * 0.5
