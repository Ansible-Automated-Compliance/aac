-- compliance_results: one row per evaluation of a framework on a subject.
--
-- This file is the only definition of the table. The aac_compliance_db role
-- and scripts/install_postgres.sh both run it, so the two install paths cannot
-- drift apart. tests/test_db_single_definition.py fails if a second
-- CREATE TABLE for it appears anywhere else.
CREATE TABLE IF NOT EXISTS compliance_results (
    id                    SERIAL PRIMARY KEY,
    hostname              VARCHAR(255),
    ip_address            VARCHAR(45),
    framework             VARCHAR(100) NOT NULL,
    policy_name           VARCHAR(255),
    policy_version        VARCHAR(100),
    total_controls        INTEGER,
    passed_controls       INTEGER,
    failed_controls       INTEGER,
    compliance_percentage DECIMAL(5,2),
    compliant             BOOLEAN,
    violations            JSONB,
    metadata              JSONB,
    evaluation_timestamp  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    facts_id              INTEGER
);
CREATE INDEX IF NOT EXISTS idx_results_hostname   ON compliance_results(hostname);
CREATE INDEX IF NOT EXISTS idx_results_framework  ON compliance_results(framework);
CREATE INDEX IF NOT EXISTS idx_results_timestamp  ON compliance_results(evaluation_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_results_compliant  ON compliance_results(compliant);
