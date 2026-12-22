"""What an LLM call costs, in US dollars.

List prices per million tokens, from the provider's public price page
(platform.claude.com/docs/en/about-claude/pricing, read on 2026-12-21). They are
an estimate of the bill, not the bill: negotiated discounts, marketplace terms
and later price changes are not known here. The operator can set or override any
price (``llm_prices`` in the scan config), and that always wins.

A model with no known price is never counted as free. It is charged at the
highest price in the table and named in the status, so a dollar cap still holds
and the operator can see why it is spending faster than expected.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

_MTOK = 1_000_000


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens."""

    input: float
    output: float
    cache_read: float
    cache_write: float      # 5-minute cache; the 1-hour cache costs 1.6 times this


def _price(inp: float, out: float, cache_read: float) -> Price:
    return Price(inp, out, cache_read, inp * 1.25)


# Keyed by the "<family>-<version>" part of the model id.
_LIST_PRICES: Dict[str, Price] = {
    "fable-5-2": _price(8, 40, 0.20),
    "mythos-5-2": _price(8, 40, 0.20),
    "fable-5-1": _price(10, 50, 0.25),
    "mythos-5-1": _price(10, 50, 0.25),
    "fable-5": _price(10, 50, 1),
    "mythos-5": _price(10, 50, 1),
    "opus-5-6": _price(4, 20, 0.20),
    "opus-5-5": _price(4, 20, 0.20),
    "opus-5": _price(5, 25, 0.50),
    "opus-4-8": _price(5, 25, 0.50),
    "opus-4-7": _price(5, 25, 0.50),
    "opus-4-6": _price(5, 25, 0.50),
    "opus-4-5": _price(5, 25, 0.50),
    "opus-4-1": _price(15, 75, 1.50),
    "opus-4": _price(15, 75, 1.50),
    "sonnet-5-6": _price(2, 10, 0.10),
    "sonnet-5-5": _price(2, 10, 0.10),
    "sonnet-5": _price(2, 10, 0.20),
    "sonnet-4-6": _price(3, 15, 0.30),
    "sonnet-4-5": _price(3, 15, 0.30),
    "sonnet-4": _price(3, 15, 0.30),
    "haiku-5-5": _price(0.10, 0.50, 0.01),
    "haiku-4-5": _price(1, 5, 0.10),
}
# Haiku 5.5 costs more once the whole prompt (cache included) passes this size.
_LONG_PROMPT_TOKENS = 100_000
_LONG_PROMPT_PRICES = {"haiku-5-5": _price(0.50, 2.50, 0.05)}

# Used for a model nobody gave a price for.
_FALLBACK = max(_LIST_PRICES.values(), key=lambda p: p.output)

# The version is one or two short numbers: an 8-digit date after it is a
# snapshot, not a version.
_MODEL_RE = re.compile(r"claude-([a-z]+)-(\d{1,2})(?:-(\d{1,2}))?(?!\d)")
# Regional and multi-region endpoints cost 10% more than the global one.
_REGIONAL_RE = re.compile(r"(?:^|/)(?!global\.)[a-z]{2,4}\.anthropic\.")
_REGIONAL_FACTOR = 1.1

_overrides: Dict[str, Price] = {}


def parse_prices(value: Any) -> Dict[str, Price]:
    """Read operator prices: ``{"model": {"input": 1, "output": 2}}`` or the
    text form ``model=1/2, other=0/0`` (input/output[/cache read]).

    Raises ValueError naming the entry it could not read."""
    if not value:
        return {}
    entries: Dict[str, Any] = {}
    if isinstance(value, dict):
        entries = value
    elif isinstance(value, str):
        for part in filter(None, (p.strip() for p in re.split(r"[,\n]", value))):
            name, sep, numbers = part.rpartition("=")
            if not sep:
                raise ValueError(f"price '{part}' must look like model=input/output")
            entries[name] = numbers.split("/")
    else:
        raise ValueError("prices must be text or an object")
    return {str(name).strip().lower(): _parse_one(str(name).strip(), raw)
            for name, raw in entries.items()}


def _parse_one(name: str, raw: Any) -> Price:
    try:
        if isinstance(raw, dict):
            numbers = [raw["input"], raw["output"]]
            if raw.get("cache_read") is not None:
                numbers.append(raw["cache_read"])
        else:
            numbers = list(raw)
        values = [float(n) for n in numbers]
    except (KeyError, TypeError, ValueError):
        values = []
    if not name or len(values) not in (2, 3) or any(
            not math.isfinite(v) or v < 0 for v in values):
        raise ValueError(f"price for '{name}' must be input/output in dollars per million tokens")
    # With no cache price, cached input is charged as ordinary input.
    return _price(values[0], values[1], values[2] if len(values) == 3 else values[0])


def set_prices(value: Any) -> None:
    prices = parse_prices(value)
    _overrides.clear()
    _overrides.update(prices)


def price_for(model: str, prompt_tokens: int = 0) -> Optional[Price]:
    """The price of ``model``, or None when nobody knows it."""
    name = (model or "").strip().lower()
    if name in _overrides:
        return _overrides[name]
    match = _MODEL_RE.search(name)
    if not match:
        return None
    key = "-".join(part for part in match.groups() if part)
    price = _LIST_PRICES.get(key)
    if price is None:
        return None
    if prompt_tokens > _LONG_PROMPT_TOKENS:
        price = _LONG_PROMPT_PRICES.get(key, price)
    if _REGIONAL_RE.search(name):
        price = Price(*(getattr(price, field) * _REGIONAL_FACTOR
                        for field in ("input", "output", "cache_read", "cache_write")))
    return price


def cost_usd(model: str, usage: Any) -> Tuple[float, bool]:
    """(cost, price_known) of one call. No usage reported means no cost."""
    tokens = _tokens(usage)
    if not any(tokens):
        return 0.0, True
    inp, out, read, write_5m, write_1h = tokens
    price = price_for(model, prompt_tokens=inp + read + write_5m + write_1h)
    known = price is not None
    price = price or _FALLBACK
    total = (inp * price.input + out * price.output + read * price.cache_read
             + write_5m * price.cache_write + write_1h * price.cache_write * 1.6)
    return total / _MTOK, known


def _tokens(usage: Any) -> Tuple[int, int, int, int, int]:
    """(uncached input, output, cache read, 5-minute write, 1-hour write).

    Anthropic reports uncached input apart from the cache counts; the OpenAI
    shape reports the whole prompt and how much of it was cached."""
    if not isinstance(usage, dict):
        return 0, 0, 0, 0, 0

    def count(source: Any, key: str) -> int:
        try:
            return max(0, int((source or {}).get(key) or 0))
        except (AttributeError, TypeError, ValueError, OverflowError):
            return 0

    if "input_tokens" in usage or "output_tokens" in usage:
        written = count(usage, "cache_creation_input_tokens")
        hour = min(written, count(usage.get("cache_creation"), "ephemeral_1h_input_tokens"))
        return (count(usage, "input_tokens"), count(usage, "output_tokens"),
                count(usage, "cache_read_input_tokens"), written - hour, hour)
    prompt = count(usage, "prompt_tokens")
    cached = min(prompt, count(usage.get("prompt_tokens_details"), "cached_tokens"))
    return prompt - cached, count(usage, "completion_tokens"), cached, 0, 0
