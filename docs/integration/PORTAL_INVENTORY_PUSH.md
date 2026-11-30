# Send inventory to the Portal

**Version:** v1.0
**Date:** 2026-11-30
**Authors:** Tim Coulter; Claude (Anthropic).

Every connection between AAC and the Customer Portal starts on the customer side. The customer's AAC pushes data to the Portal and fetches signed bundles and manifests from it. The Portal never connects inward: it does not call a customer endpoint, launch a customer job or read a customer database, because a customer's security review will not allow an outside service to do so. This applies to every installation, including labs and demos.

This page covers the inventory leg: the job template **AAC - Push Inventory to Portal** (`ansible/playbooks/push_inventory_to_portal.yml`) reads the software catalog from your own compliance database and sends it to the Portal, which uses it to match CVEs for your tenant.

## What it sends

The rows of the `inventory_catalog` view, built by "AAC - Refresh Inventory Catalog (patch intelligence)":

| Field | Notes |
|---|---|
| `vendor`, `product`, `version`, `cpe` | `product` and `version` are required; `vendor` and `cpe` are left out when empty |
| `host_count` | How many hosts carry it. Host names are not sent: the catalog aggregates them away |
| `source` | `auto` (collected) or `manual` (declared) |
| `first_seen_at`, `last_seen_at` | Timezone-aware ISO-8601 |

Each run sends the **full** catalog under a new snapshot id (`inv-<UTC time>-<random>`), in batches of at most 5000 rows and 1.5 MB (the Portal accepts 5000 rows and 2 MiB). Rows reach the Portal as batches arrive; rows the Portal holds that are absent from the snapshot are retired only when the final batch is accepted. A batch sent twice is harmless.

**An empty catalog is sent as one empty final batch, so the Portal retires every inventory row it holds for the tenant.** That is the correct result when the catalog really is empty. If the refresh job failed or has not run, run it first: an empty catalog from a broken refresh looks the same as an empty estate.

## Prerequisites

1. A Portal token with scope `inventory_push`, with its token id, issued by the Portal operator for your tenant.
2. The tenant id the token belongs to, and the Portal URL (`https://`; the token is never sent over plain HTTP).
3. A reachable compliance database and a recent "AAC - Refresh Inventory Catalog (patch intelligence)" run.
4. Outbound HTTPS from the execution environment to the Portal. Nothing inbound is needed. If the Portal's certificate is signed by a private CA, install that CA in the execution environment. TLS verification is on by default through `portal_validate_certs`, then `aac_validate_certs`; a blank value means on.

## Configuration

| Variable | Where it comes from |
|---|---|
| `portal_url` | The "AAC Portal Inventory Push" credential, or `site_config.yml` |
| `portal_tenant_id` | The credential, or `site_config.yml` |
| `portal_inventory_push_token_id` | The credential, or the vault (`vault_portal_inventory_push_token_id`) |
| `portal_inventory_push_token` | The credential, or the vault (`vault_portal_inventory_push_token`). Never a plain file, never a command line |
| `pg_host`, `pg_port`, `pg_db`, `pg_user`, `pg_password` / `compliance_db_password` | As for the other database playbooks (in AAP, the variables of the job template's inventory; or `site_config.yml`). The job only reads, in a read-only session; `pg_user` can be `compliance_reader` |
| `aac_portal_push_max_items`, `aac_portal_push_max_body_bytes`, `aac_portal_push_max_retries`, `aac_portal_push_max_rate_limit_waits` | Optional limits; see `ansible/roles/aac_portal_inventory_push/defaults/main.yml` |

The `aac_portal_push_*` names win over the short `portal_*` names when both are set.

## Set it up in AAP

1. Run "AAC - Seed Portal Inventory Push" once (`seed_portal_inventory_push.yml`). It creates the credential type "AAC - Portal Inventory Push (extra_vars)", the credential "AAC Portal Inventory Push" (only when absent; rotate the token by editing it in AAP), the job template and a daily schedule that is created disabled.
2. Launch "AAC - Push Inventory to Portal" with **Job type: Check**. It reads and validates the catalog, sends nothing, and reports how many rows and batches it would send. Fix any row it names.
3. Launch it normally. The job log shows each batch (rows, bytes, HTTP status, the Portal's status) and the totals, including `rows_retired`. The token is not in the log.
4. Enable the schedule, or add the template to your nightly workflow after the refresh job. Keep "allow simultaneous" off.

## When it fails

| Message starts with | Meaning and fix |
|---|---|
| `N of M catalog rows do not meet the Portal contract; nothing was sent` | A row is outside the contract (empty `product` or `version`, a value too long, a timestamp without a timezone). The message names the row and field. Nothing is truncated. Correct the inventory or the manual product declaration and run again |
| `HTTP 401` | The Portal did not accept the token: wrong or expired secret or token id, or the token lacks scope `inventory_push` |
| `HTTP 403` | The token is not valid for this tenant, or the tenant is inactive. Check that `portal_tenant_id` is the tenant the token was issued for |
| `HTTP 409` | The Portal found a gap in the sequence. Run the job again; a new run starts a new snapshot |
| `HTTP 413` | A batch is larger than the Portal accepts. Lower `aac_portal_push_max_body_bytes` or `aac_portal_push_max_items` |
| `HTTP 422` | The Portal rejected a batch and applied none of it. The message gives the catalog row and field |
| `still rate limited (HTTP 429)` | The Portal limits requests per client address. The job waits and retries; run again later if it gives up |
| `no response from the Portal` / `kept answering HTTP 5xx` | Network or Portal failure after the retries (the same batch is resent each time). Run again; a new run uses a new snapshot id, and rows the failed run already upserted are simply refreshed |
| `TLS verification of the Portal failed` | The certificate is not trusted by the execution environment. Install the CA there |
| `HTTP 3xx` | The Portal URL redirected. Redirects are never followed, so the token cannot be sent elsewhere; set `portal_url` to the final `https://` address |
| `portal_url must start with https://` or `The Portal inventory push is not configured` | A required value is missing; see Configuration |
| `psycopg2 is not available` / `cannot connect to the compliance database` | Use the AAC Compliance EE, and check the database host and credentials |

## Upgrading from the Portal bridge

Earlier releases shipped `services/aac_portal_bridge`, a service the Portal called to read the catalog. It is removed. An installation that deployed it should:

1. Create and run the push job as above, so the Portal's copy of the inventory keeps updating.
2. Remove the bridge: in the namespace where it ran, delete the Route, Service and Deployment named `aac-portal-bridge` and the Secret `aac-portal-bridge` (it held the bridge tokens).
3. Remove the `api-portal-bridge` host and `aac_bridge_url` from your inventory, and any firewall or route rule that exposed the bridge to the Portal.
4. Tell the Portal operator to revoke the old pull tokens (`inventory_pull`).

The unit tests (`ansible/roles/aac_portal_inventory_push/tests/`) run the response handling against a fake Portal. A run against a live Portal has not been recorded yet.
