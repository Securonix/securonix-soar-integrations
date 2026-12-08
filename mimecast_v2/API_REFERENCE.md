# Mimecast v2 — API Reference

Separate SOAR integration for **Mimecast API 2.0** (OAuth Client ID / Client Secret). The original **Mimecast** connector remains API 1.0 (HMAC) only.

Official documentation: [Mimecast API 2.0](https://mimecastsupport.zendesk.com/hc/en-us/articles/34000397477011-API-Integrations-Mimecast-API-2-0-Jun-2023)

## Authentication

| Step | Detail |
|------|--------|
| Token URL | `POST {oauth_url}` — default `https://api.services.mimecast.com/oauth/token` |
| Grant | `grant_type=client_credentials`, `client_id`, `client_secret` (form-urlencoded) |
| API calls | `Authorization: Bearer <access_token>` to `{base_url}` — default `https://api.services.mimecast.com` |

Create credentials under **Administration → Services → API and Platform Integrations → API 2.0 Applications**. Assign the **API Products** and **Application Role** needed for the actions below; a successful token alone does not guarantee endpoint access.

## Connection parameters

| Parameter | Required | Default |
|-----------|----------|---------|
| `client_id` | Yes | — |
| `client_secret` | Yes | — |
| `base_url` | No | `https://api.services.mimecast.com` |
| `oauth_url` | No | `https://api.services.mimecast.com/oauth/token` |

## Actions (same paths as API 1.0 connector)

| SOAR action | Endpoint |
|-------------|----------|
| Test connection | `POST /api/audit/get-audit-events` |
| Get Threats | `POST /api/ttp/url/get-logs` |
| Block / Unblock Sender | `POST /api/managedsender/permit-or-block-sender` |
| List Blocked Senders | `POST /api/policy/blockedsenders/get-policy` |
| Remove Message | `POST /api/message-finder/remove` |
| Get URL Reputation | `POST /api/ttp/url/get-url` |

Request and response bodies use the standard Mimecast `meta` / `data` JSON envelope.