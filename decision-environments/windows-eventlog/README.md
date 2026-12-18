# Decision Environment — `de-windows-eventlog`

**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** what the stock decision environment image contains and how ansible-rulebook resolves project-bundled collections ("Why this DE exists"), the EDA REST call and the EDA screens ("How to register", "How to create an activation"), the event IDs the rulebook watches (the rulebook `windows_golden_enforcement.yml` is not in this repository), and the expected `pywinrm` version — these need a registry, a running EDA controller or the demo repository. The Containerfile, `build.sh`, the `lab.eda` collection and the plugin's arguments were checked against the tree on that date.

Decision Environment for the Windows Golden Image Drift Watcher EDA activation.

## Why this DE exists

The supported Decision Environment that ships with AAP (`registry.redhat.io/ansible-automation-platform-27/de-supported-rhel9:latest`, the base image of this Containerfile; the AAP 2.6 image is the same with `-26`) doesn't ship `pywinrm`, so the `winrm_eventlog` event-source plugin can't import the `winrm` package. ansible-rulebook also doesn't reliably pick up project-bundled collections at activation runtime — the collection needs to be installed system-wide in the DE image.

The image is not prebuilt and is not published to any registry: build it before running the Windows golden-image rulebook.

This Containerfile fixes both:

1. `pip3.12 install pywinrm requests-ntlm` — gives the plugin the Python WinRM client it needs (and NTLM transport for corporate Windows hosts using `transport: ntlm`)
2. `COPY ... ansible_collections/lab → /usr/share/ansible/collections/...` — bakes the `lab.eda` collection (which wraps the `winrm_eventlog` plugin) onto the image so ansible-rulebook resolves `lab.eda.winrm_eventlog` by FQCN (the copy is owned by UID 1000, the user the image runs as)

## How to build

From a machine that has podman, the AAC repo cloned (`build.sh` finds the repository root with `git rev-parse`), a login to `registry.redhat.io` for the base image, and network reach to your container registry (for AAP, the Private Automation Hub route):

```bash
cd <repo-root>/decision-environments/windows-eventlog
REGISTRY=<hub-route> ./build.sh
```

`build.sh` builds the image, lists the baked-in event-source plugins, logs in and pushes. Its settings are environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `REGISTRY` | none (required unless `TAG` is set) | Registry host; the image is tagged `$REGISTRY/de-windows-eventlog:latest` |
| `TAG` | `$REGISTRY/de-windows-eventlog:latest` | Full image reference, if you want a different name or tag |
| `REG_USER`, `REG_PASS` | unset | Registry login. Set both, or neither if you have already run `podman login` |
| `TLS_VERIFY` | `false` | Passed to `podman login` and `podman push`. Set `true` when the registry has a trusted certificate |

Or manually:

```bash
cd <repo-root>
podman build -t <hub-route>/de-windows-eventlog:latest \
  -f decision-environments/windows-eventlog/Containerfile .
podman push <hub-route>/de-windows-eventlog:latest   # add --tls-verify=false only for a self-signed registry
```

The build context must include `collections/ansible_collections/lab` — that's why the COPY is `collections/...` (relative to repo root) and the Containerfile gets built from the repo root, not from this directory.

## How to register the DE in EDA

```bash
# TOKEN: an AAP token, read from your vault (vault_aap_local_mcp_token in
# ansible/vars/vault_secrets.yml). Do not paste the value into the command line.
read -rs TOKEN
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  https://<aap-gateway>/api/eda/v1/decision-environments/ \
  -d '{
    "name": "DE Windows EventLog",
    "description": "de-supported-rhel9 + pywinrm + lab.eda collection",
    "image_url": "<hub-route>/de-windows-eventlog:latest",
    "organization_id": <organization-id>,
    "eda_credential_id": <registry-credential-id>
  }'
```

`<registry-credential-id>` is the id of an EDA credential of type "Container Registry" for `<hub-route>`, which lets EDA pull the image; create one if it does not exist (`build.sh` prints the same three steps when it finishes). Add `-k` to `curl` only when the gateway certificate is self-signed.

When you create the activation through the API instead of the UI, the credential field on the activation is `eda_credentials` (a list of ids), not `eda_credential_ids`; the wrong name fails with "The rulebook requires a RH AAP credential." (noted in `build.sh`).

## How to create an activation using this DE

Through the EDA UI:
- Rulebook: `windows_golden_enforcement.yml`. It is a demo rulebook and is not in this repository: `extensions/eda/rulebooks/README.md` lists it among the rulebooks that belong to the maintainers' `aac-demos` repository, so the activation uses the EDA project that carries it.
- Decision Environment: `DE Windows EventLog`
- Credentials: the Red Hat Ansible Automation Platform credential the activation uses to launch job templates (`AAP Controller Token (Sentinel Demo)` in `ansible/eda/README.md`)
- Variables (paste as YAML):
  ```yaml
  windows_host_ip: <address of the Windows host>
  windows_admin_user: Administrator
  windows_admin_password: <from your vault: vault_windows_admin_password in ansible/vars/vault_secrets.yml>
  ```

The plugin polls WinRM every 10 seconds by default (`interval`), on port 5985 over `http` with `basic` transport unless the rulebook sets `port`, `scheme` or `transport`. The first poll of each log only records the newest record id, so events written before the activation started are not replayed. The rulebook watches event IDs 5007 (Defender real-time change), 2003 (Firewall settings change), 7036 (service state change), 4719 / 4956 (audit policy changes).

To write your own rulebook against the plugin, the arguments and the emitted event are documented at the top of `collections/ansible_collections/lab/eda/plugins/event_source/winrm_eventlog.py`.

## Verifying the build worked

```bash
podman run --rm <hub-route>/de-windows-eventlog:latest \
  python3.12 -c "import winrm; print('pywinrm', winrm.__version__)"

podman run --rm <hub-route>/de-windows-eventlog:latest \
  ls /usr/share/ansible/collections/ansible_collections/lab/eda/plugins/event_source/
```

Expected:
- `pywinrm 0.5.0` (or later)
- `winrm_eventlog.py` listed
