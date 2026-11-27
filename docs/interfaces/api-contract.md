# Reader/Owner HTTPS API contract

The reader/owner service exposes only the routes below, under `/v1`, over TLS 1.3. FastAPI documentation UIs are disabled; the machine-readable contract is `GET /v1/openapi.json`. There is no user-registration route.

Request bodies are limited to 64 KiB (413 `too_large` before parsing); usernames, grantees and buyers to 64 characters, passwords to 1,024, TOTP codes to 16. Except for login, MFA completion, and OpenAPI, requests require `Authorization: Bearer <session>`. All request bodies reject undeclared fields.

## Routes

| Method and path | Request | Success | Authorization action |
|---|---|---|---|
| `POST /v1/auth/login` | `{"username": str, "password": str}` | `200 {"mfa_token": str}` | Password check |
| `POST /v1/auth/mfa` | `{"mfa_token": str, "code": str}` | `200 {"session": str}` | TOTP completion |
| `POST /v1/auth/reauth` | `{"code": str}` | `204` | Live session + TOTP |
| `POST /v1/auth/logout` | none | `204` | Live session |
| `GET /v1/assets/{asset_id}/telemetry` | Query: `signal` repeated 1–10 times; optional `since`, `until` epoch seconds | `200 {"asset_id": str, "epoch": int, "samples": [{"signal": str, "ts": float, "value": float}], "truncated": bool}` | `READ_STORED`, once per requested signal |
| `GET /v1/assets/{asset_id}/latest` | Query: `signal` repeated 1–10 times | Same response shape as telemetry; newest value per signal no older than 10 seconds | `READ_LIVE`, once per requested signal |
| `GET /v1/assets/{asset_id}/grants` | none | `200 [{"id": int, "grantee": str, "signals": [str], "modes": ["stored" or "live"], "not_before": float, "not_after": float}]` | `READ_AUDIT` (owner only) |
| `POST /v1/assets/{asset_id}/grants` | `{"grantee": str, "signals": [str] (1–20), "modes": ["stored" or "live"] (1–2), "not_after": float}` | `201 {"grant_id": int}` | `GRANT` |
| `DELETE /v1/assets/{asset_id}/grants/{grant_id}` | none | `204` | `REVOKE` |
| `POST /v1/assets/{asset_id}/enroll` | `{"code": str}` | `204` | `ENROLL` |
| `POST /v1/assets/{asset_id}/transfers` | `{"buyer": str}` | `201 {"transfer_id": int}` | `OFFER` |
| `POST /v1/transfers/{transfer_id}/accept` | none | `204` | `ACCEPT` |
| `POST /v1/transfers/{transfer_id}/cancel` | none | `204` | `CANCEL` |
| `GET /v1/assets/{asset_id}/audit` | none | `200 {"events": [{"ts": float, "actor": str, "action": str, "outcome": "allow" or "deny", "reason": str}], "truncated": bool}`: the current ownership epoch's events only, newest 1,000, oldest first | `READ_AUDIT` |

For telemetry, `until` defaults to the server clock and `since` defaults to `until - 3600`. Windows greater than 24 hours or with `since > until` are rejected. Signal identifiers must belong to the asset catalog. Authorization is all-or-nothing: if any requested signal is denied, no samples are returned and the denial is audited. Only rows from the asset's current ownership epoch are returned. At most 10,000 samples are returned: when more match, the newest 10,000 are returned (oldest first) and `truncated` is `true`; narrow the window to page back. Every allowed read request, and every listing of grants or the audit log, is itself audited. `GET .../grants` lists only grants of the current epoch.

## Errors

Every error response is exactly:

```json
{"error": "code"}
```

| HTTP | Code | Meaning |
|---:|---|---|
| 400 | `bad_request` | Invalid body, query, signal grant input, or time window |
| 401 | `unauthenticated` | Missing, malformed, expired, or invalid bearer session; invalid credentials or MFA |
| 403 | `forbidden` | The PDP denied the action; internal denial reasons are not exposed |
| 404 | `not_found` | Unknown route, asset catalog, or requested telemetry signal |
| 409 | `conflict` | Conflicting transfer or ownership state |
| 413 | `too_large` | Request body over 64 KiB |
| 429 | `rate_limited` | Account locked: 5 failed password or TOTP attempts (login, MFA or reauth) lock it for 15 minutes and end its sessions |
| 500 | `internal` | Unexpected server failure; details are logged server-side without entering the response |
