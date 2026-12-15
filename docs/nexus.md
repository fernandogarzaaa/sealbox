# sealbox for NeXus: Ostendo preset, row tools, owner API

sealbox sits between the NeXus app's cloud models (OpenAI) and the real Ostendo data. Models get typed, stable
tokens for personal data and clear business fields. Only the owner's local app can turn tokens back into real
values, through a separate loopback API that is never an MCP tool.

```
cloud model  <-- MCP (127.0.0.1:8765/mcp) -->  sealbox  <-- owner API (127.0.0.1:8766) --  NeXus app (local Node)
               tokens only; gate + budget + audit           detokenize just before display / posting
```

## Quick start (macOS, native)

```bash
cd ~/Documents/SENORTECH/sealbox
uv venv .venv && uv pip install --python .venv/bin/python -e .
VAULT=~/Documents/SENORTECH/nexus-ai-data/sealbox-vault
.venv/bin/sealbox --vault $VAULT init                      # master key -> ~/.config/sealbox/master.key (600)
.venv/bin/sealbox --vault $VAULT ingest-preset ostendo ~/Documents/SENORTECH/nexus-ai-data/ostendo-clone-20261215-1407
.venv/bin/sealbox --vault $VAULT owner-key init            # owner key -> ~/.config/sealbox/owner.key (600)
.venv/bin/sealbox --vault $VAULT serve --transport http --host 127.0.0.1 --port 8765 --owner-port 8766
```

* `ingest-preset ostendo <dir>` reads `<dir>/csv/OSTENDO.<TABLE>.csv.gz` (19 tables) and Zoe's CSVs from
  `<dir>/zoe/` or `<dir>/../zoe/`. Dates in `d/m/yyyy` become DATE, `d/m/yyyy h:mm:ss AM` TIMESTAMP, all-numeric
  columns BIGINT/DOUBLE. Codes, numbers with leading zeros, postcodes and phone-like columns stay text.
  Datasets are named `ostendo_<table>` (lower case) and `zoe_<file>`.
* It writes `<vault>/nexus.yaml` (field modes, reviewable, no data) and a run_sql policy per dataset, and raises
  the session budgets for row-level work (50 MB released, 100k calls per server process).
* Options: `--pass-through` (see Profiles), `--token-hex N` (4..16 hex digits per token, default 8),
  `--overwrite` (re-ingest).
* The budget and the audit log are per server process. Restarting `serve` resets the budget.

## Profiles and field modes

Every field has a `mode` in `nexus.yaml`: `tokenize` (with a `kind`), `clear` or `deny`.

**default** (typed stable tokens, business fields in clear):

| Field | Mode |
|---|---|
| company names (CUSTOMER of a business, SUPPLIER, invoice names) | clear |
| customers of type `End User` (private individuals) | `tokenize` CUSTOMER_NAME (`personal_customer_types` in nexus.yaml) |
| contact people (CONTACTNAME, ORDERCONTACT, PRIMARYCONTACT, DELIVERYNAME, ...) | `tokenize` PERSON_NAME |
| staff (SALESPERSON, BUYER, SYSUSER*, ...) | `tokenize` STAFF_NAME |
| e-mail columns | `tokenize` EMAIL; the token keeps the domain: `[EMAIL_2c1e5f60@acme.com.au]` |
| phone / fax / mobile | `tokenize` PHONE (normalised: `+61 3 9421 7788` and `(03) 9421-7788` share a token) |
| street lines (`*ADDRESS1..3`) | `tokenize` ADDRESS; suburb/city, state, postcode and country stay clear |
| COMPANYOFFICIALNUMBER (ABN) | `tokenize` ABN |
| MEMBERSHIPNUMBER | `tokenize` ID |
| notes, messages, instructions, ADDITIONALFIELD_n, order descriptions | `tokenize` TEXT: the text stays, PII inside it is tokenized |
| item codes, descriptions, quantities, stock, prices, totals, PO numbers, dates, web sites | clear |
| bank / BSB / IBAN / password / API key / secret-like | `deny` (dropped, in every profile) |

**pass-through** (opt-in, `ingest-preset ostendo <dir> --pass-through`): every field is clear except the
bank/password-like ones, which are dropped. The gate still strips prompt injection, enforces size caps and
budgets, and audits every call. `tokenize_text` returns the text unchanged except for injection stripping.
To switch profile later, re-ingest with `--overwrite` (or edit `profile:` in nexus.yaml and restart).

Tokens are `HMAC-SHA256(key derived from the vault master key, kind || normalised value)`, so the same value has
the same token in every table, every call and every restart, and different kinds never collide.
A private customer's name has a CUSTOMER_NAME token; as an order contact the same person has a PERSON_NAME token.
Every customer also has a `customerToken` (`[CUSTOMER_ID_...]`), the key `price_for` takes.

## Response envelope (every MCP tool)

MCP `tools/call` returns `result.content[0].text` (JSON text) and the same object in `result.structuredContent`:

```jsonc
{"status": "ok", ...tool fields..., "notes": ["..."], "budget": {"epsilon_remaining": 30.0, "bytes_remaining": 49990000}}
{"status": "denied", "reasons": [{"rule": "raw_value|output_bytes|leakage_budget|...", "detail": "..."}], "hint": "...", "budget": {...}}
{"status": "error", "error": "message", "budget": {...}}
```

`notes` appears when the gate changed something (for example removed prompt-injection text). Unknown values are
`null` or `found: false`, never zero.

Token pattern (for clients): `\[([A-Z][A-Z0-9_]{0,31}?)_([0-9a-f]{4,16})(?:@([A-Za-z0-9.-]+))?\]`.

## Row-level MCP tools

### resolve_customer

Request `{"hint": string, "limit"?: int (1..20, default 5)}`. The hint can mix a company name, e-mail or domain,
phone, contact name, ABN, postcode, and tokens (for example the output of `tokenize_text`).

```jsonc
{"status": "ok",
 "candidates": [
   {"customerToken": "[CUSTOMER_ID_25fa6ce0]",
    "score": 1.0,                                  // 0..1
    "matchedOn": ["contact_name", "email", "email_domain", "name", "phone", "abn", "customerToken", "postcode"],
    "fields": {"CUSTOMER": "Acme Plumbing Pty Ltd", "CUSTOMERTYPE": "Dealer", "CUSTOMERSTATUS": "Active",
               "CUSTOMERCITY": "Richmond", "CUSTOMERSTATE": "VIC", "CUSTOMERPOSTALCODE": "3121",
               "CUSTOMEREMAIL": "[EMAIL_876c2d6e@acmeplumbing.com.au]", "CUSTOMERPHONE": "[PHONE_b4168b52]",
               "PRIMARYCONTACT": "[PERSON_NAME_70e6b64a]", "DELIVERYADDRESS1": "[ADDRESS_dee3780f]",
               "PRICELEVEL": "Gold", "DISCOUNTPERCENT": 5.0, "...": "..."}}],
 "total_matches": 1, "budget": {...}}
```

Free-mail domains (gmail.com, bigpond.com, outlook.com, ...) only match on the exact address, never the domain.

### get_entity

Request `{"dataset": string, "key": string, "fields"?: [string], "include_lines"?: bool (default true)}`.
`dataset` is an alias (`customer`, `contact`, `supplier`, `item`, `stock`, `warehouse`, `location`, `sales_order`,
`sales_line`, `invoice`, `purchase_order`, `receipt`, `sell_price`, `buy_price`) or a vault name
(`ostendo_salesheader`). Keys: customer = name or customerToken, supplier = SUPPLIER, item = ITEMCODE,
sales_order / purchase_order = ORDERNUMBER, invoice = INVOICENUMBER, receipt = RECEIPTNUMBER, others = SYSUNIQUEID.

```jsonc
{"status": "ok", "dataset": "ostendo_salesheader", "found": true, "keyColumn": "ORDERNUMBER", "unique": true,
 "record": {"ORDERNUMBER": "SO10450", "ORDERDATE": "2026-11-01", "CUSTOMER": "Acme Plumbing Pty Ltd",
            "ORDERADDRESS1": "[ADDRESS_dee3780f]", "ORDERCITY": "Richmond", "ORDERSTATE": "VIC", "ORDERPOSTALCODE": "3121",
            "ORDERCONTACT": "[PERSON_NAME_70e6b64a]", "PURCHASEREFERENCE": "PO-77800", "ORIGINALTOTALAMOUNT": 100.0,
            "ORDERNOTES": "Deliver to [ADDRESS_dee3780f], Richmond VIC 3121; call [PERSON_NAME_70e6b64a] on [PHONE_b4168b52]."},
 "customerToken": "[CUSTOMER_ID_25fa6ce0]",
 "lines": [{"LINENUMBER": "1", "LINECODE": "SNR-1001", "LINEDESCRIPTION": "Brass ball valve 15mm", "ORDERQTY": 2, "ORDERUNITPRICE": 12.5}],
 "lines_truncated": false, "budget": {...}}
{"status": "ok", "dataset": "ostendo_customermaster", "found": false, "budget": {...}}
```

Empty fields are omitted; `deny` fields never appear. Lines are capped at 200 (`lines_truncated`).

### stock_for

Request `{"itemCodes": [string]}` (1..200, case-insensitive).

```jsonc
{"status": "ok", "items": [
  {"itemCode": "SNR-1001", "found": true,
   "item": {"ITEMCODE": "SNR-1001", "ITEMDESCRIPTION": "...", "ITEMUNIT": "EA", "ITEMSTATUS": "Active",
            "ONHANDQTY": 140, "AVAILABLEQTY": 120, "FREEQTY": 120, "DEMANDQTY": 20, "SUPPLYQTY": 0,
            "REORDERLEVEL": 10, "PRIMARYSUPPLIER": "..."},
   "byWarehouse": [{"warehouse": "MEL", "qty": 120.0, "locations": 2}]},
  {"itemCode": "NOPE-1", "found": false, "note": "unknown item: stock is unknown, not zero"}],
 "budget": {...}}
```

### price_for

Request `{"customerToken": "[CUSTOMER_ID_...]", "itemCodes": [string]}`.

```jsonc
{"status": "ok", "customerToken": "[CUSTOMER_ID_25fa6ce0]", "items": [
  {"itemCode": "SNR-1001", "found": true, "description": "...", "unit": "EA",
   "stdSellPrice": 12.5, "stdSellPriceIncTax": 13.75, "priceLevel": "Gold",
   "levelMethod": "Fixed Price ($Value)", "levelFactor": 10.0,
   "unitPrice": 10.0,               // null when the method is unknown: never invented
   "basis": "fixed_price | std_sell_price | std_plus_percent | std_minus_percent | std_plus_amount | std_minus_amount | unknown: ...",
   "customerDiscountPercent": 5.0, "netUnitPrice": 9.5,
   "qtyBreaks": [{"minQty": 50.0, "percent": 5.0}]},
  {"itemCode": "ZZZ", "found": false, "unitPrice": null, "note": "unknown item: price unknown"}],
 "caveat": "computed from the item price level and customer discount in the data pack; ...", "budget": {...}}
```

### tokenize_text

Request `{"text": string}` (up to 50,000 characters), for example an inbound customer e-mail.

```jsonc
{"status": "ok",
 "text": "From: [PERSON_NAME_70e6b64a] <[EMAIL_498506df@acmeplumbing.com.au]>\n...\nShip to: [ADDRESS_0d042e2f], Wollongong NSW 2500\n...",
 "entities": [{"token": "[EMAIL_498506df@acmeplumbing.com.au]", "kind": "EMAIL", "customerToken": "[CUSTOMER_ID_25fa6ce0]"},
              {"token": "[PHONE_9b7f0337]", "kind": "PHONE"}],
 "budget": {...}}
```

Replaced: e-mail addresses (also `jane (at) acme dot com`), names and street lines already in the vault (matched
regardless of case, spacing, punctuation, zero-width characters, HTML tags/entities, full-width digits, and
"Last, First" order), Australian street lines, PO boxes, phone numbers (AU formats and `+intl`), checksum-valid
ABNs, display names in `From:/To:/Cc:`, sign-off names and "my name is ..." phrases, and withheld (bank-like)
values. Kept: company names, domains, PO numbers, item codes, quantities, prices, dates, suburb/state/postcode
and the rest of the notes. Prompt-injection sentences are replaced by `[sealbox: removed suspected
prompt-injection content]`. New values first seen here are stored encrypted in the vault so the owner can
detokenize them after a restart. `customerToken` is set when the value belongs to a known customer.

The existing tools (`list_datasets`, `describe_dataset`, `run_sql`, `get_result`, `budget_status`, `run_python`)
are unchanged. In run_sql, customer references are `[CUSTOMER_ID_...]` tokens and the tokenize-mode fields are
typed tokens; TEXT fields are aggregate-only. The Ostendo preset disables run_python; none of the row tools need it.

## Owner API (local only, never MCP)

Start it with `serve ... --owner-port 8766`, or on its own with `sealbox --vault $VAULT owner-api --port 8766`.

* binds 127.0.0.1 only (any other host is refused at start-up) and rejects non-loopback peers;
* requires `Authorization: Bearer <contents of ~/.config/sealbox/owner.key>` (file must be chmod 600; create it
  with `sealbox owner-key init`; override with `--owner-keyfile` or `$SEALBOX_OWNER_KEYFILE`);
* rejects requests with an `Origin` header (browsers) and a `Host` other than `127.0.0.1|localhost|[::1]:<port>`;
* bodies up to 2 MB; no request logging; each call is written to the audit log (sizes only).

`POST http://127.0.0.1:8766/v1/detokenize`, `Content-Type: application/json`, one of:

```jsonc
{"text": "Ship to [ADDRESS_0d042e2f], Wollongong"}         -> {"status": "ok", "text": "Ship to Unit 4/17 Crown Lane, Wollongong"}
{"tokens": ["[EMAIL_498506df@acmeplumbing.com.au]", "[PHONE_00000000]"]}
                                                            -> {"status": "ok", "values": {"[EMAIL_...]": "jane@...", "[PHONE_00000000]": null}}
{"value": {"any": ["json", "[PERSON_NAME_70e6b64a]"]}}      -> {"status": "ok", "value": {"any": ["json", "Jane Citizen"]}}
```

Errors: `401` missing/wrong key, `403` non-loopback peer / bad Host / Origin present, `400` bad body, `413` too
large, `404` other paths. `GET /v1/health` (with the key) -> `{"status": "ok", "service": "sealbox-owner"}`.
Unknown tokens are left as they are (`text`/`value`) or `null` (`tokens`).

Node example:

```js
import { readFileSync } from "node:fs";
const key = readFileSync(`${process.env.HOME}/.config/sealbox/owner.key`, "utf8").trim();
const r = await fetch("http://127.0.0.1:8766/v1/detokenize", {
  method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
  body: JSON.stringify({ text: draft }) });
const { text } = await r.json();   // show / post this, never send it back to a model
```

Python: `from sealbox.nexus import detokenize; detokenize(obj, vault="...")`, or `Engine.detokenize_owner(obj)`.
CLI: `sealbox --vault $VAULT detokenize "text"` or `echo '{"a":"[PHONE_..]"}' | sealbox --vault $VAULT detokenize --json`.

Keep the owner key away from the model process: the NeXus app reads it, the MCP client config never contains it.

## MCP client (Node)

Streamable HTTP at `http://127.0.0.1:8765/mcp` (DNS-rebinding protection on for loopback hosts):

```js
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
const mcp = new Client({ name: "nexus", version: "1.0.0" });
await mcp.connect(new StreamableHTTPClientTransport(new URL("http://127.0.0.1:8765/mcp")));
const r = await mcp.callTool({ name: "tokenize_text", arguments: { text: inboundEmail } });
const out = r.structuredContent ?? JSON.parse(r.content[0].text);
```

Raw JSON-RPC: `POST /mcp` with `Accept: application/json, text/event-stream`, `initialize`, then
`notifications/initialized`, then `tools/call` `{"name": "...", "arguments": {...}}`, echoing the
`Mcp-Session-Id` response header. Replies come as one SSE `message` event holding the JSON-RPC response.

## Docker on the Mac (`--network none`)

The run_python sandbox uses Linux namespaces, which macOS does not have. The NeXus tools never call run_python
(the preset turns it off), so they run natively on macOS. For the strongest isolation, run sealbox in Docker
with no network at all and talk to it over stdio:

```bash
docker build -t sealbox ~/Documents/SENORTECH/sealbox
docker run --rm -i --network none \
  -v ~/Documents/SENORTECH/nexus-ai-data/sealbox-vault:/vault \
  -v ~/.config/sealbox/master.key:/run/secrets/sealbox.key:ro \
  sealbox serve                                   # MCP over stdio; the NeXus app spawns this command
echo '{"x":"[PHONE_b4168b52]"}' | docker run --rm -i --network none \
  -v ~/Documents/SENORTECH/nexus-ai-data/sealbox-vault:/vault \
  -v ~/.config/sealbox/master.key:/run/secrets/sealbox.key:ro sealbox detokenize --json
```

With `--network none` a container cannot publish ports, so the HTTP transport and the owner HTTP API are for the
native install; in Docker use stdio for MCP and `detokenize --json` for the owner side. The vault mount is
read-write because the audit log and the encrypted map of tokens first seen in free text live in it.

## Known limits

* Free-text detection is pattern-based: a lone first name or surname not in a sign-off, leetspeak
  (`J4ne`), or encoded text (base64) is not recognised. Values already in the vault are matched far more
  robustly than new ones.
* Stable tokens let a model check whether a value it already knows is in the vault (it can tokenize a guess and
  compare tokens). The query budget bounds this; it is inherent in stable tokens.
* `price_for` covers price levels and the customer discount only; Ostendo pricing matrices and contract prices
  are not in the data pack.
* run_sql loads a whole table into memory the first time a query names it; the largest tables
  (INVENTORYTRANSACTIONS, SALESLINES, SALESINVOICELINES) take a while and a lot of memory the first time.
