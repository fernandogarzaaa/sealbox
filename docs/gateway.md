# NeXus model gateway

One egress point between NeXus (app, nightly jobs, every agent) and the cloud models (OpenAI, Jev). It runs on the
VM's loopback only and:

1. **Masks every identifying value** in every string of every request (message text, content parts, tool-call
   arguments parsed as JSON, tool definitions incl. enums, Jev states, instructions and option names used as keys):
   * a **dictionary** of every name, contact, e-mail, phone, ABN, street line, site name and staff name in the Ostendo
     TEST clone, built into DuckDB nightly (`build-dict`), matched exact + normalised (case, spacing, punctuation),
     company core names without "Pty Ltd", short names (first words of a long name), short values as whole words, and
     **fuzzy** (one edit) on multi-word names;
   * **patterns / context** for values not in Ostendo: e-mails (also obfuscated), phones, ABNs, street lines and PO
     boxes, bank details (BSB, account, IBAN, SWIFT next to their label), and names in From/To/Cc headers,
     Attn/Receiver labels, greetings, sign-offs, signature blocks and "my name is".
   Each value becomes a typed token (`[CUSTOMER_NAME_…]`, `[PERSON_NAME_…]`, `[EMAIL_…@domain]`, `[ADDRESS_…]`, …),
   the same for the same value in every call. Product data (item codes, descriptions, specs, quantities, prices,
   suburbs) stays readable. Tokens already in a request (from the app's own sealbox) are left alone.
2. **Turns tokens in the answer back** into exactly what the caller sent (only this request's tokens).
3. **Records every call in DuckDB** (`calls`, `messages`, `fields`, `payloads`): caller, route, model, status,
   outcome, latency, scan time, tokens, cost, masked-value counts by kind/path. Stored payloads are the tokenized ones
   only; pictures are replaced by their size and hash.
4. **Holds the keys** (read from files in the private folder; the app needs none) and the **daily caps** (all calls,
   and the OCR route's own picture and dollar caps).

Fail closed only when the scan itself errors (or the record cannot be written). Unknown values are masked one by
one; a call is never held because something looked odd.

Pictures cannot be masked: they are accepted only on `/ocr/v1/chat/completions` (cloud OCR fallback), within its
caps, and each such call is logged as such.

## Routes

| Caller uses | Goes to |
|---|---|
| `POST /v1/chat/completions` | OpenAI chat (text only; `stream: true` answered as one SSE event) |
| `POST /v1/responses` | OpenAI Responses (text only) |
| `POST /v1/embeddings` | OpenAI embeddings |
| `POST /ocr/v1/chat/completions` | OpenAI chat with pictures (OCR caps) |
| `POST /jev/v1/systemone` | Jev |
| `GET /healthz` | counts only |

`x-nexus-caller: app:e2d` names the caller in the record.

## Commands

```
python -m sealbox.gateway build-dict --out dict.duckdb --pack <ostendo pack>            # or
python -m sealbox.gateway build-dict --out dict.duckdb --config-file hosted.env.json --expect-origin http://192.168.1.216:82
python -m sealbox.gateway serve --config gateway.json
python -m sealbox.gateway calls --capture gateway-calls.duckdb --day 2026-12-19
python -m sealbox.gateway leak-check --db dict.duckdb --capture gateway-calls.duckdb
```

`gateway.json`: `port`, `openai_key_file`, `jev_key_file`, `token_key_file` (created if missing), `dict_db`,
`capture_db`, `log_file`, `daily_usd` (default 1.00), `ocr_daily_images` (50), `ocr_daily_usd` (0.20),
`reload_every_s` (dictionary hot reload, 60).

DuckDB is pinned to **1.5.6** (the version in the VM's sealbox venv), see `requirements-gateway.txt`.

## Leak test

`eval/gateway_leak_harness.py` replays real inputs through a live gateway into a recording fake upstream and checks
every outbound body with an independent checker (`leakcheck.py`, word n-grams, not the scanner's matcher). It writes
counts only.
