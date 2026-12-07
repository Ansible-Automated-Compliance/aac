#!/usr/bin/env python3
"""No evidence, no pass: the Linux STIG mapper against the policies themselves.

Renders ansible/tasks/stig_linux_build_opa_input.yml for a host on which every
STIG supplement task returned nothing (timed out, failed, command absent) and
evaluates the result against each Linux STIG module. Any control that is not
Open is a control that passes on missing evidence: the script lists it and
exits 1.

Needs `opa` on PATH and the policy library. Not a pytest test for that reason;
tests/stig_mapper/test_mapper_missing_evidence.py holds the mapper side.

Usage: check_no_pass_without_evidence.py [<policy library root>]   (default: policies/)
"""
import json
import pathlib
import subprocess
import sys
import tempfile

import yaml
from ansible.utils.unsafe_proxy import wrap_var

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
from _ansible_render import render_set_fact  # noqa: E402

MODULES = ["rhel_9", "rhel_8", "oracle_linux_9", "oracle_linux_8"]


def main():
    library = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "policies"
    data = json.loads((HERE / "fixture_linux_collected.json").read_text())
    data["ansible_facts"] = {"hostname": "fixture-host", "distribution": "RedHat", "distribution_version": "9.4"}
    data["custom_facts"] = {"stig_raw": {k: "" for k in data["custom_facts"]["stig_raw"]}}
    tasks = yaml.safe_load((ROOT / "ansible/tasks/stig_linux_build_opa_input.yml").read_text())
    build = next(t for t in tasks if "set_fact" in t and "opa_input" in t["set_fact"])
    opa_input = render_set_fact(build, {"opa_hostname": "fixture-host", "inventory_hostname": "fixture-host",
                                        "facts_data": wrap_var(data)})["opa_input"]
    bad = 0
    with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
        json.dump(opa_input, fh, default=str)
        fh.flush()
        for module in MODULES:
            query = f"data.stig.{module}.main.compliance_report"
            res = subprocess.run(["opa", "eval", "-f", "json", "-d", str(library / "benchmarks" / "stig" / module),
                                  "-i", fh.name, query], capture_output=True, text=True, check=True)
            report = json.loads(res.stdout)["result"][0]["expressions"][0]["value"]
            # rule_results names the controls; a library without it still states the count
            not_open = [r["rule"] for r in report.get("rule_results", []) if r["status"] != "Open"]
            print(f"{module}: {report['passed_controls']}/{report['total_controls']} passed on no evidence"
                  + (f" -> {not_open}" if not_open else ""))
            bad += len(not_open) + int(report["passed_controls"] != 0) + int(bool(report.get("compliant")))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
