# aac_portal_inventory_push

Sends the customer's software-inventory catalog to the AAC Customer Portal. The
customer's AAC opens the connection; the Portal never calls in.

The role reads `inventory_catalog` from the compliance database (read-only
session), validates every row against the Portal's inventory push contract,
and POSTs it in contiguous batches under a fresh snapshot id
(`POST {portal_url}/api/portal/v1/tenants/{tenant_id}/inventory`). All of that
is in the module `library/aac_portal_inventory_push.py`; the role resolves its
configuration and reports the result.

Operator page (what it sends, setup in AAP, every failure message, upgrading
from the retired bridge): `docs/integration/PORTAL_INVENTORY_PUSH.md`.

Playbook: `ansible/playbooks/push_inventory_to_portal.yml`. Seeder (credential
type, credential, job template, disabled schedule):
`ansible/playbooks/seed_portal_inventory_push.yml`.

## Variables

See `defaults/main.yml`. Required: `portal_url` (https), `portal_tenant_id`,
`portal_inventory_push_token` (scope `inventory_push`),
`portal_inventory_push_token_id`, and the database host. The canonical
`aac_portal_push_*` names win over the short names. TLS verification is on
unless `portal_validate_certs` (then `aac_validate_certs`) is explicitly false.

## Behaviour worth knowing

- Check mode (`--check`) reads and validates, sends nothing, reports rows and
  batches.
- A row outside the contract fails the job naming the row and field before
  anything is sent. Nothing is truncated.
- Network errors and 5xx resend the same batch with bounded backoff; `replayed`
  and `already_final` count as success; 429 waits; 401, 403, 409, 413 and 422
  fail with a message that names the likely cause.
- An empty catalog is sent as one empty final batch (the Portal retires its
  rows for the tenant).
- The token is a `no_log` argument, is read only from the module arguments, and
  is scrubbed from every message.

## Tests

`python -m pytest ansible/roles/aac_portal_inventory_push` runs without a
database or network (fake HTTP layer).
