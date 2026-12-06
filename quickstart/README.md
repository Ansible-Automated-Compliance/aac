# AAC on a laptop: the quickstart

**Version:** v1.0

See what an AAC assessment produces before you install anything. One script starts the evidence
database with sample results, two of the product dashboards, and the policy engine with the Rego
library, in about fifteen seconds once the images are pulled. The only thing you need is
[podman](https://podman.io/docs/installation).

```bash
git clone https://github.com/Ansible-Automated-Compliance/aac.git
cd aac
quickstart/up.sh
```

Open the two links it prints. When you are done, `quickstart/down.sh` removes everything.

## What you are looking at

| Piece | What it is | Where |
|---|---|---|
| Compliance dashboard | The product dashboard `grafana/dashboards/aac_compliance_dashboard.json`, unchanged | `http://127.0.0.1:3000/d/aac-compliance-001` |
| Technical debt heat map | The product dashboard `grafana/dashboards/technical_debt_heatmap.json`, unchanged | `http://127.0.0.1:3000/d/aac-tech-debt-001` |
| Evidence database | PostgreSQL with three of the product's tables, loaded from `seed/sample_results.sql` | inside the pod only |
| Policy engine | Open Policy Agent serving the whole Rego library at the commit this repository pins | `http://127.0.0.1:8181` |

Everything listens on `127.0.0.1` only. Grafana is read-only with no login. The policy engine
answers queries only: loading or changing policy through its API is refused
(`quickstart/opa/authz.rego`). The database password is generated for each run, is not written
anywhere and is never on a command line.

## The sample data is captured, not invented

The rows are real assessment results from a lab that ran AAC under Ansible Automation Platform
between April and October 2026.

| Host or device | Benchmark | Results |
|---|---|---|
| `rhel9-app-01`, `rhel9-app-02` | CIS Red Hat Enterprise Linux 9 | 70 and 63 |
| `rhel10-app-01` | CIS Red Hat Enterprise Linux 10 | 2 |
| `ubuntu22-web-01` | CIS Ubuntu Linux 22.04 | 12 |
| `win2022-app-01` | CIS Microsoft Windows Server 2022 | 20 |
| `al2023-app-01` | CIS Amazon Linux 2023 | 4 |
| `pfsense-fw-01` | CIS pfSense firewall | 42 |
| `vyos-router-01` | CIS VyOS router | 39 |

The heat map shows the 255 technical debt items the product derived from the RHEL 9 results of
four hosts.

What was changed before publication, and what was not:

- **Changed:** host names were replaced and addresses set to `192.0.2.x`. Result metadata was cut
  to the operating system and section fields.
- **Left out:** the evidence hash chain, the stored facts and the signed certifications, because
  they refer to the original host names. A real install has all three.
- **Not changed:** scores, control counts, violation text and policy versions.
- **Shifted when loaded:** `up.sh` moves every timestamp forward by one fixed amount, so the newest
  result is dated today. The spacing between results is as recorded. The compliance link opens on
  the last 200 days, because some hosts were last assessed months before the newest result.

Panels for frameworks with no sample rows are empty: the Sentinel panel on the compliance
dashboard, and the NERC CIP, AMI and sovereignty panels on the heat map.

## Evaluate something yourself

The dashboards show stored results. The policy engine is live, so you can make a decision of your
own. This is the call an AAC playbook makes after it has gathered a host's facts.

```bash
quickstart/evaluate.sh cis_rhel9 policies/examples/rhel9/facts.json
quickstart/evaluate.sh pqc quickstart/samples/pqc_rhel9_host.json
```

| Sample | What it is | Expected |
|---|---|---|
| `policies/examples/rhel9/facts.json` | The library's own example of RHEL 9 facts | 352 controls evaluated, 25 failed |
| `quickstart/samples/pqc_rhel9_host.json` | A post-quantum readiness inventory captured from a RHEL 9.8 container: 77 rows of certificates, SSH and TLS settings | 22 controls evaluated, 4 failed |

Edit a value in either file and run it again to see the decision change. Every framework in the
library answers the same way, at `data.<key>.main.compliance_report`; the keys are listed in
`policies/docs/FRAMEWORKS.md`.

## What this is not

The quickstart shows results and decisions. It does not scan anything, and a decision you make
with `evaluate.sh` is not stored. In a real install, Ansible Automation Platform does the rest of
the cycle:

| Step | Quickstart | Installed AAC |
|---|---|---|
| Scan (fact gathering with Ansible) | not included; sample facts are supplied | every host, device, cloud account and SaaS tenant Ansible can read |
| Evaluate (OPA and the Rego library) | yes, live | yes |
| Record (evidence database) | sample rows, read-only | every result, with a hash chain and signed certifications |
| Report (dashboards and exports) | two dashboards | all dashboards, plus OSCAL, SARIF and HDF exports |
| Mitigate and validate | not included | job templates and Event-Driven Ansible, under your change control |

To install it: [`install/README.md`](../install/README.md).

## Settings

| Variable | Default | Use |
|---|---|---|
| `AAC_QS_GRAFANA_PORT` | `3000` | Grafana port on `127.0.0.1` |
| `AAC_QS_OPA_PORT` | `8181` | OPA port on `127.0.0.1` |
| `AAC_QS_NO_OPA` | unset | `1` skips OPA and the policy library download |
| `AAC_QS_ENGINE` | `podman` | Container engine command |
| `AAC_QS_POSTGRES_IMAGE` | `quay.io/sclorg/postgresql-15-c9s:latest` | For example `registry.redhat.io/rhel9/postgresql-15` |
| `AAC_QS_GRAFANA_IMAGE` | `docker.io/grafana/grafana:10.4.2` | For example `registry.redhat.io/rhel9/grafana` |
| `AAC_QS_OPA_IMAGE` | `docker.io/openpolicyagent/opa:1.10.0` | |

The defaults are images that need no registry login. The first run downloads them and the
policy library (a git submodule), which takes a few minutes; later runs take about fifteen
seconds.

## Tested

Run on macOS with podman 5 (2026-12-05): all 16 data-bearing queries of the compliance dashboard
and 25 of the 31 heat map queries return rows from the sample; the six others are the empty
panels named above. Not yet run on RHEL or Windows.

*Authors: Tim Coulter, Claude (Anthropic).*
