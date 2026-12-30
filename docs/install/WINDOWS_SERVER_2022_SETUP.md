# Windows Server 2022 CIS Compliance Setup Guide

**Author:** Tim Coulter & Claude
**Date:** November 24, 2025
**Repository:** ansible-automated-compliance/aac
**Last reviewed:** 2026-12-15

---

## Overview

Complete CIS compliance validation for **Windows Server 2022** using modular OPA policies and Ansible automation via WinRM.

### Architecture

```
Windows Servers → WinRM → Ansible (fact collection) → OPA (policy evaluation) → Reports
```

---

## Policy modules (updated 2026-10-15)

`policies/benchmarks/cis/windows_server_2022_modular/` is generated from the **CIS Microsoft Windows Server 2022
Benchmark v5.1.0** workbook and covers all 408 recommendations: one module per benchmark section (1 Account
Policies, 2 Local Policies, 5 System Services, 9 Firewall, 17 Advanced Audit Policy, 18 and 19 Administrative
Templates), a shared evaluator (`lib.rego`) and the two Manual recommendations as attestations. Profile (member
server / domain controller, Level 1 / 2, Next Generation), fact contract and decision rules: the module's
`README.md` in the policies submodule.

- **Entrypoint:** `POST /v1/data/cis_windows_server_2022/main/compliance_report` on the security OPA service
  (`opa_security_url`)
- **Framework key:** `cis_windows_2022` (`cis_windows_2022_key_main.rego`); the directory
  `policies/benchmarks/cis/windows_server_2022/` holds the earlier single-file policy (package
  `cis_windows_server_2022_legacy`, catalog entry "CIS Windows Server 2022 (legacy)")
- **Collector:** `ansible/playbooks/cis_windows_server_2022_assessment.yml`, driven by the policy's
  `data/collector_manifest.json` (registry values, per-user hives, `auditpol /backup`, `secedit /export`,
  `Win32_ComputerSystem.DomainRole`). Survey / extra_vars: `cis_windows_level`, `cis_windows_next_generation`,
  `cis_windows_attestations`.

---

## Prerequisites

### Windows Server Requirements

1. **Windows Server 2022** (Datacenter or Standard edition)
2. **PowerShell 5.1+** (included by default)
3. **WinRM enabled** for remote management
4. **Network connectivity** to Ansible controller on ports 5985 (HTTP) or 5986 (HTTPS)

### Ansible Controller Requirements

1. **pywinrm** Python package installed (the `aac-compliance-ee` and `aac-windows-ee` execution environments include it)
2. **ansible-core 2.15+** with the `ansible.windows` collection, 2.7.0 or later (`win_powershell`, `win_feature_info`)
3. **Network access** to Windows servers on WinRM ports

---

## Windows Server Configuration

### Step 1: Enable WinRM (Run on each Windows Server as Administrator)

```powershell
# Enable PowerShell Remoting
Enable-PSRemoting -Force

# Configure WinRM for HTTPS (recommended for production)
winrm quickconfig -transport:https

# Configure firewall rule for HTTPS WinRM
New-NetFirewallRule -Name "WinRM-HTTPS" `
                     -DisplayName "Windows Remote Management (HTTPS-In)" `
                     -Enabled True `
                     -Direction Inbound `
                     -Protocol TCP `
                     -LocalPort 5986

# Verify WinRM is listening
Test-WSMan
```

### Step 2: Configure Authentication (Choose One)

#### Option A: NTLM Authentication (Domain Environments)
```powershell
# NTLM is enabled by default, no additional configuration needed
winrm get winrm/config/service/auth
```

#### Option B: Basic Authentication (Testing Only - Not Secure)
```powershell
# Enable basic auth (use only for testing!)
Set-Item WSMan:\localhost\Service\Auth\Basic -Value $true

# Allow unencrypted traffic (testing only!)
Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $true
```

#### Option C: Certificate-Based Authentication (Most Secure)
```powershell
# Create self-signed certificate
$cert = New-SelfSignedCertificate -DnsName "$env:COMPUTERNAME" `
                                   -CertStoreLocation Cert:\LocalMachine\My

# Create HTTPS listener
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS `
         -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# Export certificate for Ansible controller
Export-Certificate -Cert $cert -FilePath "C:\winrm-cert.cer"
```

### Step 3: Test WinRM Connectivity

From another Windows machine or the Ansible controller:

```powershell
# Test WinRM connectivity
Test-WSMan -ComputerName <server-hostname> -Port 5986 -UseSSL

# Or test from Linux/Mac with curl
curl -k https://<server-ip>:5986/wsman
```

---

## Ansible Controller Configuration

### Install WinRM Support

```bash
# Install pywinrm
pip install pywinrm

# For Kerberos authentication (optional)
pip install pywinrm[kerberos]

# Verify installation
python -c "import winrm; print('WinRM support installed')"
```

### Configure Ansible Inventory

Edit `ansible/inventory/windows_server_2022_test.yml`:

```yaml
all:
  hosts:
    win-server-01:
      ansible_host: 192.0.2.20
      ansible_user: Administrator
      ansible_password: "{{ vault_ansible_password }}"  # Use Ansible Vault in production
      ansible_connection: winrm
      ansible_winrm_transport: ntlm
      ansible_winrm_server_cert_validation: ignore
      ansible_port: 5986

  vars:
    ansible_connection: winrm
    ansible_winrm_transport: ntlm
    ansible_port: 5986
```

### Test Connectivity

```bash
cd ansible   # from the repository root

# Test WinRM connectivity
ansible -i inventory/windows_server_2022_test.yml all -m win_ping

# Expected output:
# win-server-01 | SUCCESS => {
#     "changed": false,
#     "ping": "pong"
# }
```

---

## Running Compliance Assessment

The supported way to assess real hosts is an AAP job template (see
[AAP Job Template Configuration](#aap-job-template-configuration)). The shell form below works from a
development checkout that has `ansible/vars/site_config.yml` (git-ignored; create it from
`ansible/vars/site_config.yml.example`), the vault file or database settings that role `aac_store_results`
needs, and the `policies/` submodule checked out (the playbook reads the collector manifest from it) and
loaded into OPA.

### Full Assessment

```bash
cd ansible   # from the repository root

# Run complete CIS Windows Server 2022 assessment
ansible-playbook -i inventory/windows_server_2022_test.yml \
  playbooks/cis_windows_server_2022_assessment.yml

# With verbose output
ansible-playbook -i inventory/windows_server_2022_test.yml \
  playbooks/cis_windows_server_2022_assessment.yml -v
```

### What the collector sends

The list of registry values, features and policy keys comes from the library's `collector_manifest.json`; its
`contract` section gives the shape of each fact. The facts serve the CIS, STIG and golden policies for Windows
Server 2022; this playbook evaluates the CIS policy.

| Fact | Read from |
|---|---|
| `registry` | Every key the manifest lists. `{}` means the key was read and holds none of the values, or was shown not to exist (its parent key does not list it) |
| `registry_users` | The same for each user profile loaded at the time, of local, domain and Microsoft Entra ID accounts. Left out: `.DEFAULT`, `S-1-5-18`, `S-1-5-19`, `S-1-5-20`, `S-1-5-80-…`, `S-1-5-82-…` and `*_Classes`. A profile that is not loaded (nobody signed in, no service running as that user) is not read |
| `audit_policy`, `secedit` | `auditpol /backup`; `secedit /export`, with `kerberos_policy` on a domain controller |
| `windows_features` | `win_feature_info`: Installed, Available, Removed, or Absent when the server does not know the name |
| `system_info` | Role and domain membership (`Win32_ComputerSystem`), installation type, Exchange and SharePoint services, state of the SMBv1 feature |
| `device_guard`, `tpm`, `volumes`, `firmware` | `Win32_DeviceGuard`, `Win32_Tpm`, `MSFT_Volume` and `MSFT_Partition`, `Get-ComputerInfo` and `Confirm-SecureBootUEFI` |
| `accounts` | The local users; on a domain controller all users of the domain, read from its own directory over LDAP |
| `directory_service`, `krbtgt` | Domain controller only: `MaxConnIdleTime` of the query policy in force, and the age of the krbtgt password |

A registry key that could not be read stops the assessment of that host: the job fails, names the key, and stores
nothing. Any other fact that could not be read is left out, and the policy that reads it reports missing evidence. The
task "Name what could not be read" lists each one with the reason, and the stored result carries the list
(`facts_not_read`). Run with an account that has
Administrator rights; a refused key, profile or class shows up there. On a domain controller the saved facts hold the
names of the domain's users: treat the file accordingly.

### Query OPA Directly

```bash
# The security OPA service (the value of opa_security_url for your install)
OPA=http://<opa-host>:8181

# Check if policies are loaded (policy ids are windows_server_2022_modular_<module>)
curl -s $OPA/v1/policies | jq '.result[].id' | grep windows_server_2022_modular_

# Empty facts must fail closed (compliant false, every in-scope recommendation failed)
curl -s -X POST $OPA/v1/data/cis_windows_server_2022/main/compliance_report \
  -H 'Content-Type: application/json' \
  -d '{"input": {"cis_profile": {"role": "member_server", "level": 2}}}' | jq '.result | {compliant, total_controls, failed_controls}'

# One section's per-recommendation results
curl -s -X POST $OPA/v1/data/cis_windows_server_2022/advanced_audit/compliance_report \
  -H 'Content-Type: application/json' -d '{"input": {}}' | jq '.result.results'
```

`cis_windows_2022` is not enabled by default in `ansible/vars/framework_catalog.yml`. If the first command
lists nothing, run "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`) with
`source: extra_vars` and `frameworks_to_load: cis_windows_2022`, or enable the framework for the tenant.

---

## Reports

The collected facts (the OPA input) are saved to `reports/` at the repository root on the control node; inside
the execution environment when the playbook runs as an AAP job, where the file does not outlive the job:

- **Facts:** `<hostname>_windows_2022_facts_<timestamp>.json`
- **Compliance result:** not written as a file. Role `aac_store_results` stores it in `compliance_results`
  (framework `cis_windows_2022`, policy name "CIS Windows Server 2022").

### Report Structure

The report OPA returns from `cis_windows_server_2022/main/compliance_report` (keys as in
`cis_windows_2022_main.rego`; values illustrative, the longer keys left out are `profile`, `section_results`,
`missing_inputs`, `evaluated_control_ids`, `coverage_accounting`, `no_collector_path`, `control_results` and
`control_result_counts`):

```json
{
  "framework": "cis_windows_server_2022",
  "benchmark": "CIS Microsoft Windows Server 2022 Benchmark v5.1.0",
  "version": "v5.1.0",
  "benchmark_total_controls": 408,
  "standard_total": 408,
  "total_controls": 378,
  "controls_basis": "recommendations in scope for input.cis_profile (role, level, next_generation)",
  "passed_controls": 376,
  "failed_controls": 2,
  "not_assessed_controls": 0,
  "unattested_controls": 2,
  "compliance_percentage": 99.471,
  "section_compliance_percentage": 100,
  "compliant": false,
  "violations": ["..."],
  "sections_not_assessed": [],
  "assessment_coverage_percentage": 100
}
```

---

## Integration with AAP Workflow

### PostgreSQL Tracking

The playbook stores its own result; no separate storing playbook is needed:

1. Facts are collected over WinRM and saved as JSON
2. OPA evaluates them (`cis_windows_server_2022/main/compliance_report`); no answer from OPA fails the job and
   nothing is stored
3. Role `aac_store_results` writes the row to `compliance_results` (framework `cis_windows_2022`), with the
   figures taken from the OPA report
4. Reporting from the stored rows: [Compliance Reporting](../operations/COMPLIANCE_REPORTING.md)

### AAP Job Template Configuration

The Extended install registers this template as `AAC_CIS_Windows_Server_2022_Assessment`
(`install/existing-aap/extended/playbooks/automation_execution/templates/cis_windows_server_2022_assessment.yml`).
`ansible/playbooks/seed_windows_hardening_workflow.yml` looks up a template named
"CIS Windows Server 2022 Assessment" to use as the before/after step of its hardening workflow.

**Job Template: "CIS Windows Server 2022 Assessment"**
- **Playbook:** `ansible/playbooks/cis_windows_server_2022_assessment.yml`
- **Inventory:** Windows Server 2022 inventory
- **Credentials:** Windows WinRM (machine) credential, plus the vault and evidence-database credentials
  your install uses for `aac_store_results`
- **Variables:** `opa_security_url` comes from `ansible/vars/site_config.yml` in the project checkout, or is
  set on the template as the Extended install does. Optional survey / extra variables:
  ```yaml
  opa_security_url: http://<opa-host>:8181
  target_hosts: all                  # host pattern, default all
  cis_windows_level: 2               # 1 or 2, default 2
  cis_windows_next_generation: false
  cis_windows_attestations: []       # [{control_id, attested_by, attested_on, evidence_ref}] for 1.2.3 / 2.3.11.6
  # For the STIG and golden policies, only when they are stated:
  cis_windows_classification: unclassified
  cis_windows_events_written_to_audit_server: false
  ```

---

## Troubleshooting

### WinRM Connection Failed

**Error:** `ConnectionError: HTTPSConnectionPool`

**Solutions:**
1. Verify WinRM is running: `Get-Service WinRM` (should be "Running")
2. Check firewall: `Get-NetFirewallRule -Name "WinRM-HTTPS"`
3. Test from server itself: `Test-WSMan`
4. Verify certificate: `Get-ChildItem Cert:\LocalMachine\My`

### Authentication Failed

**Error:** `401 Unauthorized`

**Solutions:**
1. Verify credentials are correct
2. Check authentication method matches: `winrm get winrm/config/service/auth`
3. For domain accounts, use: `DOMAIN\username`
4. Ensure user has Administrator privileges

### Module Not Found

**Error:** `Get-MpComputerStatus` not recognized

**Solution:** Windows Defender module may not be available on Server Core installations. The Windows Server 2022 playbook does not call Defender cmdlets: see [What the collector sends](#what-the-collector-sends).

### Self-Signed Certificate Errors

**Error:** Certificate validation failed

**Solutions:**
1. Use `ansible_winrm_server_cert_validation: ignore` for testing
2. For production, import the certificate to Ansible controller's trust store
3. Or use `ansible_winrm_ca_trust_path` to specify certificate path

---

## Security Best Practices

### Production Deployment

1. **Use Ansible Vault** for credentials:
   ```bash
   ansible-vault encrypt_string --stdin-name 'ansible_password'   # reads the value from stdin
   ```

2. **Enable HTTPS WinRM only** (disable HTTP/5985):
   ```powershell
   Get-ChildItem WSMan:\localhost\Listener | Where-Object {$_.Keys -contains "Transport=HTTP"} | Remove-Item -Recurse
   ```

3. **Use Certificate Authentication** instead of passwords

4. **Restrict WinRM firewall rules** to specific source IPs:
   ```powershell
   Set-NetFirewallRule -Name "WinRM-HTTPS" -RemoteAddress 192.0.2.0/24
   ```

5. **Enable logging** for WinRM:
   ```powershell
   Set-Item WSMan:\localhost\Service\Logging -Value 1
   ```

---

## Module Expansion

The modules are not stubs: 406 recommendations are evaluated from facts and 2 are attestations, and empty
facts fail closed. They are generated, so they are not edited by hand:

1. The module files in `policies/benchmarks/cis/windows_server_2022_modular/` are written by
   `tools/cis_generators/gen_windows_server_2022.py` in the policy library (the `policies/` submodule's own
   repository); a change is made there and arrives here as a submodule pin update
2. The generator also writes `data/collector_manifest.json`, which the playbook reads, so the collector
   follows the policy
3. Reload policies into OPA with "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`,
   `frameworks_to_load: cis_windows_2022`)

---

## Multi-OS Platform Status

Measured in the `policies/` submodule at the pinned commit on 2026-12-15 (the benchmark named is the one
each module's report states; the count is what the module reports, not a quoted figure):

| OS | Policy directory under `policies/benchmarks/cis/` | Benchmark the module reports | Recommendations in the module | Assessment playbook |
|----|----|----|----|----|
| RHEL 9 | `rhel_9/` | CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0 | 352 | `cis_rhel9_assessment.yml` |
| RHEL 8 | `rhel_8/` | CIS Red Hat Enterprise Linux 8 Benchmark v4.0.0 | 322 | `cis_rhel8_assessment.yml` |
| Rocky Linux 8 | `rocky_linux_8/` | CIS Rocky Linux 8 Benchmark v3.0.0 | 322 | `cis_rocky_linux_8_assessment.yml` |
| Ubuntu 20.04 | `ubuntu_20_04/` | CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 | 163 control ids evaluated | `cis_ubuntu_20_04_assessment.yml` |
| Ubuntu 22.04 | `ubuntu_22_04/` | CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0 | 306 | `cis_ubuntu_22_04_assessment.yml` |
| Debian 11 | `debian_11/` | Derived from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (not authored against a Debian 11 benchmark) | 163 control ids evaluated | `cis_debian_11_assessment.yml` |
| Windows Server 2019 | `windows_server_2019_modular/` | CIS Microsoft Windows Server 2019 Benchmark v5.0.0 | 400 | `cis_windows_server_2019_assessment.yml` |
| Windows Server 2022 | `windows_server_2022_modular/` | CIS Microsoft Windows Server 2022 Benchmark v5.1.0 | 408 | `cis_windows_server_2022_assessment.yml` |

How much of each module a dedicated playbook's fact collection feeds differs per operating system; each
setup guide in this directory states it for its own playbook.

---

## Additional Resources

### CIS Benchmark
- Download: [CIS Windows Server 2022 Benchmark](https://www.cisecurity.org/benchmark/microsoft_windows_server)

### Ansible Windows Modules
- Docs: https://docs.ansible.com/ansible/latest/collections/ansible/windows/

### WinRM Configuration
- Microsoft Docs: https://docs.microsoft.com/en-us/windows/win32/winrm/portal

---

**Last Updated:** November 24, 2025
**Status:** Policy module covers all 408 recommendations of v5.1.0; the playbook collects the module's fact contract from the collector manifest and stores results through `aac_store_results`
**Next Steps:** A mapper so Windows hosts can also be evaluated from stored facts (`evaluate_stored_facts.yml` skips them today)
