# Contributing to Ansible Automated Compliance (AAC)

## Table of Contents

- [Requests and Weekly Updates](#requests-and-weekly-updates)
- [Your first pull request](#your-first-pull-request)
- [Prerequisites](#prerequisites)
- [Branching and Pull Requests](#branching-and-pull-requests)
- [Adding a Compliance Policy](#adding-a-compliance-policy)
- [Adding an Ansible Playbook](#adding-an-ansible-playbook)
- [Adding an EDA Rulebook](#adding-an-eda-rulebook)
- [Testing](#testing)
- [Code Style](#code-style)

---

## Requests and Weekly Updates

You do not need to write code to contribute. If you run AAC and need a feature, a change, a report, or have found a problem, [open a request](https://github.com/Ansible-Automated-Compliance/aac/issues/new/choose) and pick the form that fits. Requests are public: leave out host names, addresses, tenant names and credentials. Security vulnerabilities go through a [private advisory](SECURITY.md), not an issue.

What was merged each week is published in [docs/updates](docs/updates/README.md), which also says how to subscribe. The update is built from pull request titles, so write the title for someone who runs AAC: `feat(scope): what they get`, `fix(scope): what was wrong`, and `feat!:` or `fix!:` when the reader must do something when they update.

---

## Your first pull request

You do not need an AAP controller, a lab, or `sudo` for a first contribution. Most of the
repository can be checked on a laptop.

```bash
# 1. Fork the repository on GitHub, then:
git clone https://github.com/<you>/aac.git && cd aac
make dev                              # .venv, test dependencies, OPA, the policies/ submodule
source .venv/bin/activate

# 2. Confirm you start from a working tree
python -m pytest tests scripts integrations ansible/roles collections -q
./scripts/validate_playbooks.sh

# 3. Make one change on a branch
git checkout -b docs/fix-the-thing     # or fix/, feat/, chore/
# ... edit ...
git commit -s -m "docs(scope): what the reader gets"
git push origin docs/fix-the-thing
gh pr create                           # or open the pull request in the browser
```

`make dev` takes about two minutes and writes only inside the clone (`.venv/` and `policies/`).
It needs Python 3.10 or newer, `git` and `curl`.

Good first changes do not have to be code: a doc that is wrong or unclear, a test for behaviour
that has none, a control mapping that needs checking against its standard, or trying an assessment
against a system you run and reporting what happened are all contributions.

**What to expect.** A maintainer replies to a new pull request or issue within 48 hours (two
working days around weekends and holidays). The reply may be a review, a question, or a note on
when the review will happen. If you hear nothing in that time, comment on the pull request; that
is a fault on our side, not an imposition on yours.

**Sign your work.** Every commit carries a `Signed-off-by:` line, which `git commit -s` adds. By
adding it you state that you wrote the change or otherwise have the right to submit it under the
project's Apache-2.0 licence, as set out in the
[Developer Certificate of Origin 1.1](https://developercertificate.org/). No contributor licence
agreement is required. If your employer has a policy on contributing to open-source projects,
follow it; this project cannot tell you what that policy is.

**Using an AI assistant.** Welcome. You remain responsible for the change: read what it wrote,
run the checks above yourself, and say in the pull request what you verified.

---

## Prerequisites

The first-pull-request path above needs none of these. They apply when you change something that
only a running platform can prove.

- Access to an AAP controller — your own, the maintainer lab, or an RHPDS cluster.
  Which one, and its address, comes from your install inventory. No address is
  hardcoded in the runnable surface (`ansible/`, `install/`,
  `scripts/`, `extensions/`, `grafana/`), and CI enforces that. Some docs and
  repo-root files still name the maintainer lab — see
  `docs/CHANGE_GOVERNANCE.md` §8, which lists that as an open gap rather than
  claiming it is closed.
- Config created: `./scripts/aac-configure.sh` (creates the three operator-owned
  files from their templates; they are gitignored and a fresh clone has none)
- The `policies/` git submodule initialized: `git submodule update --init --recursive`
- OPA CLI installed locally for policy linting: `make install` (installs OPA + required tools)

---

## Branching and Pull Requests

**Never push directly to `main`.** Every change goes through a pull request.

A PR touching a **protected path** (`policies/`, `opa/`, `.github/workflows/`,
`aap-integration/`, `ansible/`) additionally needs an `Approved-By:` trailer
from an authorized approver in the commit message — CI enforces this as policy.
See **`docs/CHANGE_GOVERNANCE.md`** for what CI checks, how review works, and
where the governance is still weaker than it looks.

**Two-approver review.** The repository has two maintainers — Tim Coulter
(`@ynotbhatc`) and Juan Medina (`@R0tt3nT0m4t0`) — listed as code owners on every
path (`.github/CODEOWNERS`). Because an author cannot approve their own PR, every
change to `main` requires the **other maintainer's** review, and the required CI
checks must pass. Branch protection enforces both.

```bash
git checkout -b feat/my-feature   # or fix/, chore/, docs/
# make changes
git push origin feat/my-feature
gh pr create
```

After merging, sync the AAP project on the controller so templates pick up the new playbooks:
- AAP → Projects → Compliance Automation → Sync

---

## Adding a Compliance Policy

Policies live in the **`policies/` submodule** (`ynotbhatc/rego_policy_libraries`). Changes to policies require a PR in that repo, not here.

To add a new framework or benchmark:

1. Create the Rego file in `policies/` following the package naming convention:
   ```
   package <framework_key>.<module>
   import rego.v1
   ```
2. Add the framework key to `opa_framework_map` in `ansible/vars/site_config.yml`,
   mapping it to the correct OPA bucket (`security`, `compliance`, or `ot`).
   That file is **not tracked** — create it with `./scripts/aac-configure.sh`
   and add the key to `ansible/vars/site_config.yml.example` as well, which is
   the tracked template every new install starts from.
3. After merging in the submodule repo, update the submodule pointer here:
   ```bash
   cd policies && git pull origin main && cd ..
   git add policies
   git commit -m "chore: update policies submodule"
   ```
4. Load the new policy into OPA via AAP template **27 — AAC - Load OPA Policies**.

### Rego v1 Requirements

All policies must use Rego v1 syntax:

```rego
package my_framework.section

import rego.v1

default compliant := false

violations contains msg if {
    not some_control
    msg := "Control description — what failed and why"
}

compliant if { count(violations) == 0 }
```

**Common pitfalls:**
- `array.concat()` takes exactly 2 arguments — use nested calls for 3+ arrays
- `default rule := false` is required — without it, a rule that never fires returns `undefined`, which propagates as `{}` at the OPA endpoint
- Use `contains` for sets, `if` for conditionals

---

## Adding an Ansible Playbook

1. Place the playbook in the appropriate subdirectory of `ansible/playbooks/`:
   - `assessment/` — compliance scans
   - `deployment/` — infrastructure deployment
   - `reporting/` — report generation
   - `operations/` — maintenance tasks (token rotation, backups)
   - `demo/` — demo scripts

2. Reference vault variables via `vars_files`:
   ```yaml
   vars_files:
     - ../vars/vault_secrets.yml
     - ../vars/site_config.yml
   ```

3. Use the OPA routing pattern — never hardcode OPA URLs:
   ```yaml
   vars:
     framework: "cis_rhel9"
   tasks:
     - include_tasks: ../tasks/resolve_opa_url.yml
     # opa_server_url is now set
   ```

4. Store results via the `aac_store_results` role — always pass `aac_result_framework`:
   ```yaml
   - include_role:
       name: aac_store_results
     vars:
       aac_result_framework: "my_framework"   # required — NOT NULL in DB
       aac_result_policy_name: "My Framework"
       aac_result_violations: "{{ violations }}"
       aac_result_compliance_pct: "{{ compliance_score }}"
   ```

5. Create a corresponding AAP job template before testing. Do **not** run playbooks with `ansible-playbook` directly — always use AAP.

---

## Adding an EDA Rulebook

Rulebooks live in `extensions/eda/rulebooks/`. They are deployed via AAP EDA and should not be run manually.

Port assignments:
| Port | Rulebook | Purpose |
|------|----------|---------|
| 5000 | `compliance_webhook_events.yml` | General compliance webhooks |
| 5001 | `ami_events.yml` | AMI/smart meter events |
| 5002 | `ai_governance_enforcement.yml` | AI governance |
| 5003 | `sentinel_github_webhook.yml` | Sentinel GitHub push events |
| 5004 | `golden_image_enforcement.yml` | Golden image drift enforcement |

After changing a rulebook:
1. Push the branch and merge the PR
2. Sync the EDA project in AAP
3. **Restart the EDA activation** — a sync alone does not reload running rulebook content

---

## Testing

### Rego Policies
```bash
# Lint all policies
make check-syntax

# Run unit tests
make test-unit

# Run with coverage
opa test policies/ tests/ --coverage
```

### Playbooks
```bash
# Syntax check (does not require running AAP)
ansible-playbook --syntax-check ansible/playbooks/<playbook>.yml
```

### Full validation
```bash
make lint    # OPA fmt + syntax
make test    # full test suite
```

---

## Code Style

- **Rego:** Use `opa fmt` (enforced by CI). Control IDs in violation messages: `"CIS 1.1.1: ..."`
- **Ansible:** Snake_case task names, always set `failed_when: false` on fact-collection tasks
- **Commits:** Conventional commits — `feat:`, `fix:`, `chore:`, `docs:`
- **Never** use `docker` — always `podman`
- **Never** run `ansible-playbook` directly — always via AAP job templates
