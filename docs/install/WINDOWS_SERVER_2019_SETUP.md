# Windows Server 2019 CIS Compliance Setup Guide

**Author:** Tim Coulter & Claude
**Date:** November 24, 2025
**Repository:** ansible-automated-compliance/aac
**Last reviewed:** 2026-12-15

---

## Overview

CIS compliance assessment for **Windows Server 2019** using modular OPA policies and Ansible automation via WinRM.

### Architecture

```
Windows Servers → WinRM → Ansible (fact collection) → OPA (policy evaluation) → Reports
```

---

## Policy Modules

Located in `policies/benchmarks/cis/windows_server_2019_modular/` (CIS Microsoft Windows Server
2019 Benchmark v5.0.0 since rego #257; at the pinned commit on 2026-12-15 the module reports 400
recommendations in seven sections):

- **`account_policies_validation.rego`** - Password, lockout, Kerberos policies
- **`local_policies_validation.rego`** - User rights assignment and security options
- **`advanced_audit_validation.rego`** - Advanced audit policy configuration
- **`system_services_validation.rego`** - Windows service configurations
- **`firewall_validation.rego`** - Windows Defender Firewall profiles
- **`admin_templates_computer_validation.rego`** / **`admin_templates_user_validation.rego`** - Administrative Templates
- **`attestation_validation.rego`** - Recommendations that need a manual attestation

The v5.0.0 modules read the same raw-fact contract as Windows Server 2022 (`registry`,
`secedit`, `audit_policy` by subcategory, `cis_profile`, `attestations`).
`cis_windows_server_2019_assessment.yml` still sends the older v4 payload, so every
recommendation reports evidence missing until that playbook is ported to the 2022 collector
(evaluated with that payload shape on 2026-12-15: 0 of 400 passed, all seven sections not assessed).
The playbook writes JSON reports and does not write to the evidence database.

### Master Orchestrator
- **File:** `cis_windows_server_2019_complete.rego`
- **API Endpoint:** `POST /v1/data/cis_windows_server_2019/compliance_assessment` on the security OPA service
  (`opa_security_url`); this is the endpoint the playbook queries
- **Report entrypoint:** `POST /v1/data/cis_windows_server_2019/main/compliance_report`
- **Framework key:** `cis_windows_2019` (`cis_windows_2019_key_main.rego`)

---

## Prerequisites

### Windows Server Requirements

1. **Windows Server 2019** (Datacenter or Standard edition)
2. **PowerShell 5.1+** (included by default)
3. **WinRM enabled** for remote management
4. **Network connectivity** to Ansible controller on ports 5985 (HTTP) or 5986 (HTTPS)

### Ansible Controller Requirements

1. **pywinrm** Python package installed (the `aac-compliance-ee` and `aac-windows-ee` execution environments include it)
2. **ansible-core 2.15+** with the `ansible.windows` collection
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

Edit `ansible/inventory/windows_server_2019_test.yml`:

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
ansible -i inventory/windows_server_2019_test.yml all -m win_ping

# Expected output:
# win-server-01 | SUCCESS => {
#     "changed": false,
#     "ping": "pong"
# }
```

---

## Running Compliance Assessment

The supported way to assess real hosts is an AAP job template (see
[AAP Job Template Configuration](#aap-job-template-configuration)). The shell form below is for a development
checkout with the `policies/` submodule loaded into OPA. The playbook does not load
`ansible/vars/site_config.yml`: supply `opa_security_url` (the security OPA service) in the inventory or as an
extra variable. It accepts hosts whose distribution is "Microsoft Windows Server 2019 Datacenter" or
"Microsoft Windows Server 2019 Standard".

### Full Assessment

```bash
cd ansible   # from the repository root

# Run complete CIS Windows Server 2019 assessment
ansible-playbook -i inventory/windows_server_2019_test.yml \
  playbooks/cis_windows_server_2019_assessment.yml

# With verbose output
ansible-playbook -i inventory/windows_server_2019_test.yml \
  playbooks/cis_windows_server_2019_assessment.yml -v
```

### Query OPA Directly

```bash
# The security OPA service (the value of opa_security_url for your install)
OPA=http://<opa-host>:8181

# Check if policies are loaded (policy ids are windows_server_2019_modular_<module>)
curl -s $OPA/v1/policies | jq '.result[].id' | grep windows_server_2019_modular_

# Test orchestrator with sample data
curl -s -X POST $OPA/v1/data/cis_windows_server_2019/compliance_assessment \
  -H 'Content-Type: application/json' \
  -d '{"input": {"password_policy": {}, "windows_defender": {}}}' | jq

# The report entrypoint
curl -s $OPA/v1/data/cis_windows_server_2019/main/compliance_report | jq
```

`cis_windows_2019` is not enabled by default in `ansible/vars/framework_catalog.yml`. If the first command
lists nothing, run "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`) with
`source: extra_vars` and `frameworks_to_load: cis_windows_2019`, or enable the framework for the tenant.

---

## Reports

Assessment reports are saved to `reports/` at the repository root (`report_dir`, overridable as an extra
variable) on the control node; inside the execution environment when the playbook runs as an AAP job, where
the files do not outlive the job:

- **Facts:** `<hostname>_windows_2019_facts_<timestamp>.json`
- **Compliance Report:** `<hostname>_windows_2019_compliance_report_<timestamp>.json`

### Report Structure

The playbook builds the report file from the OPA answer (`compliance_summary` is the policy's `summary`
object; values illustrative). The `assessment_metadata.benchmark` string is fixed in the playbook and still
reads v1.3.0; the benchmark actually evaluated is the one in `compliance_summary.benchmark`:

```json
{
  "assessment_metadata": {
    "hostname": "win-server-01",
    "fqdn": "win-server-01.example.com",
    "ip_address": "192.0.2.20",
    "assessment_time": "2025-11-24T...",
    "benchmark": "CIS Microsoft Windows Server 2019 Benchmark v1.3.0",
    "policy_package": "cis_windows_server_2019",
    "opa_server": "http://<opa-host>:8181"
  },
  "system_info": {
    "distribution": "Microsoft Windows Server 2019 Datacenter",
    "os_family": "Windows",
    "kernel": "10.0.17763.0",
    "architecture": "64-bit",
    "domain": "WORKGROUP"
  },
  "compliance_summary": {
    "benchmark": "CIS Microsoft Windows Server 2019 Benchmark v5.0.0",
    "overall_compliance": "critical",
    "compliance_percentage": 0,
    "total_controls": 400,
    "passed_controls": 0,
    "failed_controls": 400,
    "total_violations": 406,
    "risk_level": "critical"
  },
  "section_compliance": {},
  "violations": ["..."]
}
```

---

## Integration with AAP Workflow

### Add to PostgreSQL Tracking

This playbook does not store its result in the evidence database:

1. Facts and the report are written as JSON files (see [Reports](#reports))
2. `store_compliance_facts.yml` and `store_compliance_results.yml` read
   `<hostname>_facts_<timestamp>.json` and `<hostname>_compliance_report_<timestamp>.json`; this playbook
   writes `<hostname>_windows_2019_facts_...` and `<hostname>_windows_2019_compliance_report_...`, so those
   two playbooks do not pick its files up
3. Results in this repository are stored through role `aac_store_results` (as
   `cis_windows_server_2022_assessment.yml` does); this playbook does not call it yet
4. Reporting from stored rows: [Compliance Reporting](../operations/COMPLIANCE_REPORTING.md)

### AAP Job Template Configuration

**Job Template: "CIS Windows Server 2019 - Assessment"**
- **Playbook:** `ansible/playbooks/cis_windows_server_2019_assessment.yml`
- **Inventory:** Windows Server 2019 inventory
- **Credentials:** Windows WinRM credential
- **Variables:**
  ```yaml
  opa_security_url: http://<opa-host>:8181   # required: the playbook does not load site_config.yml
  ```

No seeder playbook in this repository registers this template; create it in the controller.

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

**Solution:** Windows Defender module may not be available on Server Core installations. The playbook handles this gracefully with try/catch blocks.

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

The modules are not stubs: empty or missing facts fail closed. They are generated, so they are not edited
by hand:

1. The module files in `policies/benchmarks/cis/windows_server_2019_modular/` are written by
   `tools/cis_generators/gen_windows_server_2019.py` in the policy library (the `policies/` submodule's own
   repository); a change is made there and arrives here as a submodule pin update
2. What remains to expand is collection: port `ansible/playbooks/cis_windows_server_2019_assessment.yml` to
   the manifest-driven collector of the Windows Server 2022 playbook (the module ships
   `data/collector_manifest.json`)
3. Reload policies into OPA with "AAC - Load OPA Policies" (`ansible/playbooks/load_opa_policies.yml`,
   `frameworks_to_load: cis_windows_2019`)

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
- Download: [CIS Windows Server 2019 Benchmark](https://www.cisecurity.org/benchmark/microsoft_windows_server)

### Ansible Windows Modules
- Docs: https://docs.ansible.com/ansible/latest/collections/ansible/windows/

### WinRM Configuration
- Microsoft Docs: https://docs.microsoft.com/en-us/windows/win32/winrm/portal

---

**Last Updated:** November 24, 2025
**Status:** Policy module reports 400 recommendations of v5.0.0; the playbook still sends the older payload (every recommendation evidence missing) and does not store to the evidence database
**Next Steps:** Port the playbook to the Windows Server 2022 manifest-driven collector and store results through `aac_store_results`
