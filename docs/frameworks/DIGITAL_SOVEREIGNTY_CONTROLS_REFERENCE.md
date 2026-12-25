# Digital Sovereignty Controls Reference

**142 control ids across 11 domains** (counted from the Rego at the pinned `policies/` commit; the per-control list is in [DIGITAL_SOVEREIGNTY.md](DIGITAL_SOVEREIGNTY.md))
**OPA Service:** `opa-compliance` (framework key `digital_sovereignty`)
**Policy path:** `policies/frameworks/sovereignty/digital_sovereignty/`
**Last reviewed:** 2026-12-15

---

## How Controls Work

Each control follows the same pattern:
1. **Ansible** collects facts from the target system/cloud environment
2. **OPA** evaluates the facts against Rego policy rules
3. Violations are returned with `domain`, `control`, `severity`, `description`, and `remediation`

Input data is passed as a JSON object to the OPA REST API (`<opa-compliance-url>` is the compliance OPA service for your site, `opa_compliance_url`):
```bash
POST <opa-compliance-url>/v1/data/digital_sovereignty/main/compliance_report
Content-Type: application/json
{ "input": { ... } }
```

A field that is absent or of the wrong type is reported as evidence missing and the control fails; it is never read as a pass.

---

## Input Requirements by Domain

### Data Residency
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `approved_jurisdictions` | `[string]` | ISO country codes e.g. `["AU","DE"]` |
| `approved_cloud_regions` | `[string]` | Cloud region IDs e.g. `["ap-southeast-2"]` |
| `cloud_resources` | `[object]` | Each resource needs `country`, `region`, `data_classification`, `stores_regulated_data`, `infrastructure_type` |
| `backup_configurations` | `[object]` | `backup_country`, `offsite_country` per resource |
| `dr_configurations` | `[object]` | `dr_country` per resource |
| `metadata_storage` | `object` | `location_country`, `in_approved_jurisdiction` |
| `telemetry_and_logs` | `object` | `location_country`, `in_approved_jurisdiction`, `vendor_access_to_logs` |
| `data_flows` | `[object]` | `source_country`, `destination_country`, `data_classification`, `transfer_mechanism_documented` |
| `data_flow_inventory` | `object` | `maintained` (bool), `last_review_date` (ISO 8601) |

**CSP access needed:** Read access to cloud resource metadata (region/location tags), storage bucket configs, database instance configs.

---

### Cryptographic Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `cloud_resources` | `[object]` | `key_management` (`customer_managed`/`provider_managed`), `algorithm`, `byok_enabled`, `hyok_enabled`, `data_classification` |
| `hsm_configuration` | `object` | `deployed`, `type` (`fips_140_2_level3`/etc.), `location_country`, `vendor_access_possible`, `key_material_leaves_hsm` |
| `key_management_policies` | `object` | `rotation_policy_documented`, `rotation_frequency_days`, `dual_control_enforced`, `split_knowledge_enforced`, `escrow.exists` |
| `encryption_standards` | `object` | `algorithms_approved` (list), `tls_minimum_version`, `prohibited_algorithms` (list) |
| `encrypted_resources_in_transit` | `[object]` | `tls_version`, `cipher_suite`, `involves_regulated_data` |
| `code_signing` | `object` | `implemented`, `key_location_country`, `private_key_in_approved_jurisdiction` |

**CSP access needed:** KMS key policy read, CloudHSM/equivalent config, certificate manager, TLS policy configs.

---

### Infrastructure Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `infrastructure_components` | `[object]` | `provider`, `provider_hq_country`, `physical_location_country`, `data_classification`, `subject_to_foreign_surveillance_law`, `foreign_government_access_risk`, `mitigation.encryption_before_upload` |
| `cloud_providers` | `[object]` | `hq_country`, `subject_to_cloud_act`, `sovereign_cloud_offering`, `data_processed_pct` |
| `hardware_components` | `[object]` | `manufacturer_country`, `firmware_origin_country`, `supply_chain_audited`, `known_vulnerabilities.hardware_backdoor` |
| `network_infrastructure` | `object` | `dns_provider.location_country`, `cdn.provider_hq_country`, `cdn.content_cached_in_approved_regions` |
| `concentration_limits` | `object` | `max_single_provider_pct`, `max_foreign_provider_pct` |
| `exit_strategy` | `object` | `documented`, `portability_tested`, `estimated_migration_days`, `data_portability_format_open` |
| `surveillance_law_response` | `object` | `procedure_documented`, `legal_counsel_on_retainer`, `notification_to_data_owner_required`, `challenge_mechanism_available`, `cloud_act_specific_procedure`, `fisa_702_specific_procedure` |
| `vendor_lock_in_assessment` | `object` | `conducted`, `exit_cost_acceptable`, `cost_reduction_plan_documented`, `proprietary_api_dependencies[]` (`service_id`, `mitigation_documented`) |

**CSP access needed:** Provider account metadata, billing/usage breakdown by provider, hardware inventory system.

---

### Software Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `sbom` | `object` | `maintained`, `format` (`spdx`/`cyclonedx`), `last_updated`, `coverage_pct`, `includes_transitive_dependencies` |
| `software_components` | `[object]` | `vendor_country`, `source_available`, `audited`, `forced_update_mechanism`, `telemetry_to_vendor`, `telemetry_can_be_disabled`, `license_type`, `license_reviewed` |
| `update_mechanisms` | `[object]` | `update_type` (`manual`/`automatic`/`vendor_pushed`), `requires_approval_before_update`, `update_source_in_jurisdiction` |
| `software_provenance` | `object` | `signing.all_artifacts_signed`, `signing.key_in_approved_jurisdiction`, `verification.integrity_checked_on_deploy`, `verification.hash_validation` |
| `dependency_management` | `object` | `private_registry_used`, `registry_in_approved_jurisdiction`, `dependency_pinning_enforced`, `vulnerability_scanning.enabled`, `vulnerability_scanning.last_scan_date` |
| `code_repositories` | `[object]` | `location_country`, `hosting_provider_jurisdiction`, `access_controls_adequate` |

**CSP access needed:** Package registry configs, code repository metadata, CI/CD pipeline configs, artifact signing configs.

---

### Operational Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `personnel` | `[object]` | `role`, `location_country`, `nationality_screened`, `access_level`, `vetting_current`, `foreign_government_connection` |
| `vendor_access` | `[object]` | `vendor_hq_country`, `access_type`, `sessions_monitored`, `sessions_logged`, `sessions_recorded`, `access_requires_approval`, `data_classification_accessed` |
| `support_contracts` | `[object]` | `support_personnel_location`, `right_to_refuse_foreign_access`, `data_handling_agreement`, `foreign_government_disclosure_clause` |
| `privileged_access_management` | `object` | `pam_solution_deployed`, `session_recording_enabled`, `credential_vaulting_enabled`, `just_in_time_provisioning`, `privileged_access_review_current`, `review_frequency_days` |
| `foreign_access_requests` | `object` | `policy_documented`, `legal_review_required`, `notification_to_data_owner`, `right_to_challenge` |
| `remote_operations` | `object` | `vpn_in_jurisdiction`, `jump_host_in_jurisdiction`, `remote_from_approved_countries_only` |

**CSP access needed:** IAM/identity system for personnel records, PAM tool API, access review records.

---

### Network Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `bgp_configuration` | `object` | `autonomous_system_number_owned`, `route_filtering_enabled`, `rpki_deployed`, `route_origin_validation`, `peer_list_reviewed_date`, `routes_documented` |
| `dns_configuration` | `object` | `resolver_location_country`, `resolver_under_org_control`, `dnssec_enabled`, `dns_over_https_or_tls`, `public_dns_providers_blocked`, `zone_transfers_controlled`, `dns_logs_retained_days` |
| `internet_egress` | `object` | `single_controlled_egress_point`, `egress_country`, `traffic_inspected_at_egress`, `allowed_destinations_documented`, `blocked_destinations_documented` |
| `traffic_routing` | `object` | `sensitive_traffic_transits_foreign_country`, `traffic_routed_over_approved_paths`, `encrypted_if_transits_foreign` |
| `network_monitoring` | `object` | `netflow_collection_enabled`, `deep_packet_inspection.enabled`, `anomaly_detection_enabled`, `foreign_destination_alerting`, `retention_days` |
| `network_segments` | `[object]` | `location_country`, `handles_regulated_data`, `traffic_inspected`, `encrypted_in_transit`, `routing_policy_documented` |
| `private_connectivity` | `object` | `vpn_used_for_sensitive`, `vpn_termination_country` |

**CSP access needed:** VPC/network configs, DNS resolver settings, firewall/NGFW configs, flow log settings, BGP router configs.

---

### AI/ML Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `ai_services` | `[object]` | `provider`, `provider_hq_country`, `deployment_type`, `inference_location_country`, `data_sent_for_inference`, `data_used_for_training`, `data_classification_processed`, `opt_out_of_training.available`, `opt_out_of_training.enabled`, `data_retention_by_provider_days` |
| `ml_training` | `object` | `training_data_location_country`, `training_infrastructure_country`, `data_leaves_jurisdiction_for_training` |
| `ml_models` | `[object]` | `origin`, `origin_country`, `audited_for_backdoors`, `model_weights_location_country`, `inference_in_jurisdiction` |
| `ai_governance` | `object` | `policy_documented`, `approved_ai_services_list`, `shadow_ai_controls`, `data_handling_procedures`, `human_oversight_for_decisions` |
| `ai_output_controls` | `object` | `outputs_reviewed_before_action`, `output_logging_enabled`, `output_jurisdiction` |
| `ai_bias_fairness` | `object` | `bias_audit_policy_documented`, `audit_frequency_days`, `last_audit_date`, `audit_findings_documented`, `remediation_process_documented` |
| `ai_fairness_controls` | `object` | `fairness_metrics_defined`, `fairness_thresholds_enforced`, `disparate_impact_tested`, `remediation_applied_when_breached`, `fairness_monitoring_ongoing` |

**CSP access needed:** AI/ML service configs (SageMaker, Azure ML, Vertex AI), API gateway logs for AI calls, model registry metadata.

---

### Breach Notification Sovereignty
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `breach_notification` | `object` | `policy_documented`, `procedure_tested_date`, `procedure_test_frequency_days`, `supervisory_authority_contact_in_jurisdiction`, `notification_timeline_hours`, `early_warning_timeline_hours`, `notification_channel_in_jurisdiction`, `notification_vendor_hq_country`, `data_processor_notification_procedure`, `breach_register_maintained`, `forensic_evidence_jurisdiction`, `breach_comms_encrypted`, `law_enforcement_disclosure_controlled` |
| `approved_jurisdictions` | `[string]` | ISO country codes |

**Source:** incident-response and GRC records.

---

### Geopolitical Event Triggers
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `geopolitical_risk` | `object` | `risk_register_maintained`, `last_risk_review_date`, `review_frequency_days`, `designated_sovereign_risk_owner`, `geopolitical_event_triggers[]` (`trigger_id`, `event_type`, `response_procedure_documented`, `escalation_path_defined`, `activation_criteria_defined`), `country_exit_procedures[]` (`country`, `data_egress_procedure_documented`, `infrastructure_withdrawal_plan`, `personnel_relocation_plan`), `supply_chain_geopolitical_assessment`, `regulatory_change_monitoring` |

**Source:** risk register and GRC records.

---

### DORA — Digital Operational Resilience
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `dora` | `object` | ICT risk framework (`ict_risk_management_framework_documented`, `ict_risk_framework_reviewed_date`, `ict_risk_framework_review_frequency_days`), asset register (`ict_asset_register_maintained`, `ict_asset_register_reviewed_date`, `ict_asset_register_review_frequency_days`), `rto_defined`, `rpo_defined`, business continuity (`business_continuity_plan_documented`, `business_continuity_tested_date`, `business_continuity_test_frequency_days`), incidents (`major_incident_classification_defined`, `initial_notification_timeline_hours`, `intermediate_report_timeline_hours`), testing (`digital_resilience_testing_conducted`, `digital_resilience_test_date`, `tlpt_required`, `tlpt_conducted`, `tlpt_date`), providers (`critical_ict_providers_register_maintained`, `critical_ict_providers[]` with `pct_critical_functions`, `exit_strategy_documented`, `contractual_requirements_met`), `concentration_risk_threshold_pct` |

**Source:** GRC, business-continuity and third-party-risk records.

---

### Cyber Resilience
**Required input fields:**
| Field | Type | Description |
|-------|------|-------------|
| `cyber_resilience` | `object` | `redundancy`, `backup_and_recovery`, `adversarial_testing`, `incident_response`, `threat_intelligence`, `supply_chain_resilience`, `metrics`, `governance`; the full schema is in the header of `cyber_resilience_sovereignty.rego` |
| `approved_jurisdictions` | `[string]` | ISO country codes |

**Source:** backup platform, incident-response and test records.

---

## Control Severity Definitions

| Severity | Meaning | Effect on Level |
|----------|---------|-----------------|
| `critical` | Immediate sovereignty breach — data or keys outside jurisdiction, no mitigations | Forces `NON_SOVEREIGN` regardless of score |
| `high` | Significant risk — controls missing but not yet a confirmed breach | Prevents `SOVEREIGN`; may prevent `HIGH_ASSURANCE` |
| `medium` | Documentation or procedural gaps | Counted in the violation summary. The score is the share of passing domains, and `SOVEREIGN` needs every domain to pass |

---

## Frequently Skipped Controls (and Why They Fail)

| Control | Common Failure | Fix |
|---------|---------------|-----|
| DR-002 | Sovereign data in public S3/Blob | Move to on-prem or sovereign cloud tier |
| CS-002 | HYOK not enabled for sovereign workloads | Configure HYOK in your KMS (Thales, AWS XKS, Azure mHSM) |
| CS-008 | Key escrow with foreign vendor | Remove escrow or ensure escrow provider is in-jurisdiction |
| IS-001 | Unmitigated CLOUD Act exposure | Enable `encryption_before_upload: true` or use sovereign cloud |
| IS-009 | Exit strategy not tested | Run data portability drill, update `portability_tested: true` |
| SS-005 | Automatic OS/package updates enabled | Require approval before updates (`requires_approval_before_update: true`) |
| SS-007 | Artifacts not signed | Implement sigstore/cosign or GPG signing in CI pipeline |
| OS-003 | Privileged user with foreign government connection | Review access, revoke if required |
| NS-001 | Using 8.8.8.8 or 1.1.1.1 for DNS | Deploy in-jurisdiction recursive resolver |
| AI-001 | Regulated data sent to ChatGPT/Gemini/Claude (SaaS) | Route through self-hosted or sovereign-cloud AI only |
| AI-004 | ML training in foreign cloud | Use in-jurisdiction GPU infrastructure or federated learning |

---

## Example Assessment Commands

```bash
# Full assessment (all 11 domains); <opa-compliance-url> is the compliance OPA service for your site
curl -X POST <opa-compliance-url>/v1/data/digital_sovereignty/main/compliance_report \
  -H 'Content-Type: application/json' \
  -d @examples/digital_sovereignty/compliant.json | jq '.result.sovereignty_level'

# Single domain check
curl -X POST <opa-compliance-url>/v1/data/digital_sovereignty/ai_sovereignty/report \
  -H 'Content-Type: application/json' \
  -d @examples/digital_sovereignty/compliant.json | jq '.result'

# Via AAP workflow (recommended)
# Templates → AAC - Digital Sovereignty Workflow (created by ansible/playbooks/seed_digital_sovereignty_workflow.yml)
# Survey: select domains → provide input file path → Launch
```
