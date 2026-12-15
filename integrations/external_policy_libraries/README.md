# External Policy Libraries — Trivy + Kubescape

**Last reviewed:** 2026-12-15

> **Not re-verified (2026-12-15):** the figures and behaviour of the upstream tools (592 Trivy checks, 357 Kubescape controls, the ~95% and ~23% load failures in vanilla OPA, the ~50 MB first-run download, Trivy's detection of Dockerfiles by file name, the kubescape panic under emulation), the effort estimate, and whether the image tags exist on quay.io — these need the upstream binaries, a registry or a running controller. The playbooks, the EE definition, variables, template names and the row written to `compliance_results` were checked against the tree on that date.

## At a glance

- **Integration type:** state-assessment extension via upstream CLI shellout
- **Status:** ✅ production-ready
- **Effort estimate:** 1-2 person-days to wire into a customer environment (EE rebuild + AAP templates + smoke test)
- **Dedicated EE — `aac-policy-tools-ee` v1.0.0:**
  - `trivy` v0.69.3 (Apache-2.0 / MIT checks library) — https://github.com/aquasecurity/trivy
  - `kubescape` v3.0.40 (Apache-2.0) — https://github.com/kubescape/kubescape
  - Base image `quay.io/ansible/creator-ee:v24.2.0`; default image name `quay.io/rh-ee-tcoulter/aac-policy-tools-ee` (`ee_image` in the build playbooks — override it to push to your own registry).
  - **Not bundled into the main `aac-compliance-ee`** to keep that image lean. The two AAP templates for this integration use the policy-tools EE.
- **License attribution:** see `THIRD_PARTY_LICENSES.md` at repo root

## Why this integration exists

The Rego policy library that ships with AAC covers 100+ frameworks (CIS,
STIG, NIST, ISO 27001, SOC 2, NERC-CIP, AMI, …; the measured figures are in
the repository `README.md`). It does **not** cover
two adjacent domains where mature community libraries already exist:

| Domain | Community library | Coverage |
|---|---|---|
| K8s manifest / Dockerfile / Helm / IaC misconfig | Trivy (Aqua) — 592 checks | KSV-* and DS-* IDs |
| K8s NSA-CISA Hardening Guide + MITRE ATT&CK mapping | Kubescape (ARMO) — 357 controls | C-* IDs, multiple frameworks |

Rather than re-implement these in our Rego library — they're well-maintained
upstream and would drift — we orchestrate the upstream CLIs from Ansible
playbooks. State assessment results land in the same PostgreSQL
`compliance_results` table as everything else AAC measures, so Grafana
dashboards work without modification.

## What AAC measures here

**State, not activities.** Both integrations evaluate the **content** of
an artifact — what a Kubernetes Deployment declares, what a Dockerfile
instructs, what a Helm chart renders, what a Terraform plan describes.

We do **not** measure deploy events, audit-log streams, admission
decisions, or runtime telemetry. If the customer's pipeline asks
"what's the state of this artifact?", AAC answers; the pipeline
decides whether to deploy. AAC never observes the deploy itself.

The same statement heads both playbooks (`trivy_assess_artifact.yml` and
`kubescape_assess.yml`, "What's measured" / "What's NOT measured").

## Why upstream CLI shellout (not Rego loaded into our OPA)

We considered loading both libraries' `.rego` files into our OPA
containers via the `/v1/policies` REST API. Both failed:

- **Trivy** uses Go-side builtins (`result.new`, `cidr.is_public`,
  `sh.parse_commands`) registered by Trivy's own binary at
  `pkg/rego/builtin.go`. These are NOT standard OPA features. Loaded
  into vanilla OPA, ~95% of checks fail to compile.

- **Kubescape** declares all 357 rules under a single shared package
  (`armo_builtins`) and has overlapping helper-function names across
  files. OPA's REST API loads modules incrementally and rejects
  duplicate symbols; ~23% of rules silently fail to load when this
  happens. Kubescape's own runtime loads them as a coherent bundle
  with module-merge semantics that OPA REST doesn't apply.

Both libraries are **designed to run in their own runtimes**. We delegate
evaluation to those runtimes (CLI shellout) and store the resulting state
in our own data layer. This is the open-source-clean integration path:
nothing proprietary, no upstream code vendored into our repo.

## Components

| Component | Path | Purpose |
|---|---|---|
| Playbook (Trivy) | `ansible/playbooks/trivy_assess_artifact.yml` | Runs `trivy` CLI against an artifact, parses JSON, stores to `compliance_results` |
| Playbook (Kubescape) | `ansible/playbooks/kubescape_assess.yml` | Runs `kubescape` CLI against manifest path or live cluster, parses JSON, stores to `compliance_results` |
| Dedicated EE | `ansible/execution-environments/aac-policy-tools-ee/` | Bundles `trivy` + `kubescape` binaries. Separate from `aac-compliance-ee` to keep that image lean. |
| EE build playbook | `ansible/playbooks/build_policy_tools_ee.yml` | Builds + pushes `aac-policy-tools-ee` to quay.io |
| EE manifest playbook | `ansible/playbooks/build_policy_tools_ee_manifest.yml` | Combines the per-architecture tags into one multi-arch manifest |
| Demo | `demos/external_policy_libraries/run_demo.yml` in the maintainers' `aac-demos` repository (not in this one) | 4-act demo: bad K8s, good K8s, bad Dockerfile, NSA-CISA framework view |
| Sample artifacts | `demos/external_policy_libraries/artifacts/` in `aac-demos` | `bad-deployment.yaml`, `good-deployment.yaml`, `bad.Dockerfile` |

## AAP job templates

The two playbooks name the job template each expects. No seed playbook in this
repository creates them, so add them to the controller (or to your
configuration as code) with inventory `Compliance Infrastructure`, limit
`localhost`, and the `aac-policy-tools-ee` execution environment:

| Template | Playbook | Survey vars |
|---|---|---|
| AAC - Trivy Assessment | `ansible/playbooks/trivy_assess_artifact.yml` | `artifact_path` (required), `scan_type` (config\|fs\|image, default `config`), `severity_floor` (UNKNOWN\|LOW\|MEDIUM\|HIGH\|CRITICAL, default `LOW`), `target_label` (default: base name of `artifact_path`) |
| AAC - Kubescape Assessment | `ansible/playbooks/kubescape_assess.yml` | `target_path`, `target_cluster` (bool, default `false`), `framework` (allcontrols\|nsa\|mitre\|cis-v1.10.0\|armobest\|WorkloadScan, default `allcontrols`), `target_label` (default: base name of `target_path`, or `cluster:<KUBECONTEXT>`) |

Both playbooks also take `record_to_db` (default `true`). The Trivy playbook
checks that `artifact_path` exists as a file or directory on the runner before
it runs `trivy`, whatever the `scan_type`. The Kubescape playbook needs
`target_path` or `target_cluster=true`.

## Using it

### Lint a single artifact from CI

```bash
# CI calls AAP via API
curl -X POST -H "Authorization: Bearer $AAP_TOKEN" \
  -d '{"extra_vars": {"artifact_path": "/path/to/Deployment.yaml", "scan_type": "config"}}' \
  https://<aap-host>/api/controller/v2/job_templates/<trivy-template-id>/launch/
```

Customer's CI parses the resulting `compliance_results` row to decide
whether to deploy. The decision belongs to the pipeline; AAC just
reports state.

### Sweep a directory of manifests

```bash
ansible-playbook ansible/playbooks/kubescape_assess.yml \
  -e target_path=/opt/customer-repo/manifests \
  -e framework=nsa \
  -e @ansible/vars/vault_secrets.yml --ask-vault-pass
```

Run it where the `kubescape` binary is on the `PATH` (inside
`aac-policy-tools-ee`, for example with `ansible-navigator`). The playbook
reads `ansible/vars/site_config.yml` (for `pg_host`) and needs
`compliance_db_password` to store the row; the vault file above supplies it.
Add `-e record_to_db=false` to print the summary without writing to PostgreSQL,
in which case no database password is needed.

### Run the demo

The demo playbook and its sample artifacts are kept in the maintainers'
`aac-demos` repository (see the "Demos" note in the repository `README.md`),
so this command runs from a checkout of that repository:

```bash
ansible-playbook demos/external_policy_libraries/run_demo.yml \
  -e record_to_db=false   # set true for full PostgreSQL E2E
```

## Customer-side prerequisites

- The `aac-policy-tools-ee` execution environment v1.0.0 or later (it carries the trivy + kubescape binaries; `aac-compliance-ee` does not)
- Network egress allowed to `github.com` on first run (trivy downloads its
  vulnerability + misconfig database the first time it runs; cached after)
- For Kubescape `target_cluster=true`: a valid kubeconfig with read access
  to the target cluster (the EE pod / runner needs the kubeconfig mounted
  or available via `KUBECONFIG` env var)

## Bumping versions

Each tool ships frequent releases. Bump deliberately via PR:

1. Edit `ansible/execution-environments/aac-policy-tools-ee/execution-environment.yml`
   — update the trivy + kubescape versions in the single `RUN` block (the
   block is arch-aware, so update the version once and both architectures
   pick up the matching upstream asset). Bump `ee_version` in
   `ansible/playbooks/build_policy_tools_ee.yml` and
   `ansible/playbooks/build_policy_tools_ee_manifest.yml`, and the versions in
   `THIRD_PARTY_LICENSES.md` and at the top of this document.

2. Build natively on **both** architectures (no cross-build / qemu — see
   "Why multi-arch" below):

   ```bash
   # On an amd64 host:
   ansible-playbook ansible/playbooks/build_policy_tools_ee.yml \
     -e ee_version=vX.Y.Z

   # On an arm64 host:
   ansible-playbook ansible/playbooks/build_policy_tools_ee.yml \
     -e ee_version=vX.Y.Z
   ```

   Each run pushes `<image>:vX.Y.Z-<arch>` to quay.io (`-e push_to_registry=false`
   builds without pushing). Log in to quay.io first, or supply
   `vault_quay_username` and `vault_quay_password` from your vault.

3. Combine into a multi-arch manifest from any host with podman:

   ```bash
   ansible-playbook ansible/playbooks/build_policy_tools_ee_manifest.yml \
     -e ee_version=vX.Y.Z
   ```

   This creates `<image>:vX.Y.Z` and `<image>:latest` as manifest lists.
   Consumers (arm64 pods, amd64 hosts) automatically pull the correct arch.
   `-e tag_latest=false` leaves `:latest` alone.

4. Smoke-test by running the demo against the new EE.

5. PR with diff + smoke-test evidence; it merges through the normal review in `CONTRIBUTING.md`.

### Why multi-arch (and why native, not buildx)

An OpenShift Local (CRC) cluster on an Apple-silicon Mac runs **aarch64**
pods; most AAP hosts and cloud instances are **amd64**. A single-arch image would force
one camp through qemu emulation, and **kubescape's Go runtime panics
under amd64-on-arm64 emulation** (`lfstack.push invalid packing`).
Building natively on each arch avoids that bug and is faster.

This is independent of the `aac-compliance-ee` cadence — bumping
trivy/kubescape does NOT force a rebuild of the EE that runs all your
core demos.

## Data model

Each assessment writes one row to `compliance_results`:

| Column | Trivy | Kubescape |
|---|---|---|
| `hostname` | `target_label` (artifact name) | `target_label` (artifact name or `cluster:<ctx>`) |
| `framework` | `"trivy"` | `"kubescape_<framework>"` (e.g. `kubescape_nsa`) |
| `policy_name` | `"trivy-checks"` | `"kubescape regolibrary"` |
| `policy_version` | trivy version | kubescape version |
| `compliant` | `true` iff no finding has status FAIL | `true` iff no control has status `failed` |
| `total_controls` | misconfiguration results in the Trivy report | controls in the Kubescape summary (passed, failed and skipped) |
| `passed_controls` | PASS count | passed count |
| `failed_controls` | FAIL count | failed count |
| `compliance_percentage` | PASS / total, one decimal; 100 when the report holds no results | kubescape's own complianceScore, one decimal |
| `violations` (jsonb) | FAIL findings: `{target, id, avd_id, title, severity, status, description, message, resolution, references}` | failed controls: `{control_id, name, score_factor, category, failed_resources, passed_resources}` |
| `metadata` (jsonb) | `artifact_path`, `scan_type`, `severity_floor`, `critical_fail`, `high_fail`, `tool`, `tool_version`, `evaluation_engine` | `target_path`, `target_cluster`, `framework`, `controls_skipped`, `tool`, `tool_version`, `evaluation_engine` |

## Known limitations

- **Trivy first-run download.** The first invocation of `trivy config`
  downloads ~50 MB of vulnerability + misconfig databases. Bake this
  into the EE build (or pre-warm on the runner) for faster customer
  demos.
- **Kubescape `target_cluster=true`** needs kubeconfig wiring. In CRC
  the pod needs the right token + CA. In customer environments, the
  customer provides kubeconfig as an AAP credential file.
- **Trivy file detection by name.** `trivy config` recognizes
  Dockerfile by filename (`Dockerfile`, `*.Dockerfile`) — a Dockerfile
  named `Containerfile` or `Dockerfile-prod` won't be detected as a
  Dockerfile. Customers should rename or use `scan_type=fs` for
  arbitrary-content scans.
- **Kubescape skipped-control noise.** Some controls require live
  cluster connectivity (kubelet config, etcd certs); they show as
  SKIPPED when scanning files. Counted separately in summary; not
  treated as PASS or FAIL.

## See also

- `THIRD_PARTY_LICENSES.md` — license attribution for trivy + kubescape
- `ansible/execution-environments/aac-policy-tools-ee/execution-environment.yml` —
  the EE definition and the pinned tool versions
- `policies/CLAUDE.md` — why our own Rego library uses different
  conventions than trivy / kubescape
