# ThreatDown Nebula EDR — API Reference

Official documentation: [ThreatDown Nebula API](https://api.malwarebytes.com/nebula/v1/docs)

## Authentication

1. `POST {base_url}/oauth2/token` with `Authorization: Basic base64(client_id:client_secret)` and body `grant_type=client_credentials&scope=read write execute`.
2. Send `Authorization: Bearer <access_token>` and `accountid: <nebula_account_uuid>` on every `/nebula/v1/*` call.

The account UUID is the string after `cloud.threatdown.com/` in the Nebula console URL.

## ID types (common pitfall)

| Concept | Field to use in jobs / searches |
|--------|----------------------------------|
| Endpoint | `machine.id` / `machine_id` from **Search Endpoints** |
| Detection for quarantine delete/restore | `id` from **Search Detections** (not `detection_id`) |
| Job tracking | `job_id` from issue-job responses → **Get Job** |

## Priority response actions

| SOAR action | HTTP | Command |
|-------------|------|---------|
| Isolate Host | `POST /nebula/v1/jobs` | `command.edr.isolation` + `data: {"desktop":true,"network":true,"process":true}` |
| Quarantine Malicious File | `POST /nebula/v1/jobs` | `command.threat.scan.remediate` + `data.scan_settings` with `remove: true` |
| Delete Malicious File | `POST /nebula/v1/jobs` | `command.threat.quarantine.remove` + `data.delete_items[]` |
| Unisolate Host | `POST /nebula/v1/jobs` | `command.edr.unlock` |
| Bulk Isolation | `POST /nebula/v1/jobs/bulk` | `command.edr.isolation` + `endpoints[]` and/or `queries[]` |
| Scan Host | `POST /nebula/v1/jobs` | `command.threat.scan` + `data.scan_settings` with `remove: false` |

Jobs run asynchronously when agents check in. Use **Get Job** or **Search Jobs** for status.