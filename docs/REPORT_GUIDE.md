# Reading a VulnLens report

VulnLens is for educational use only. Only scan systems you own or have explicit written permission to test.

## Start with scope

Before reading findings, confirm the report covers exactly the lab target you intended — host, ports, and time window. Findings outside your scope should not be acted on.

## Triage findings

For each finding, note:

1. **Service** — what was running and on which port.
2. **Evidence** — the banner, header, or response that triggered the finding.
3. **Impact in your lab** — what could this allow on a system you control?
4. **Fix to try** — one concrete change, e.g. update the service, disable an unused feature, or tighten configuration.
5. **Retest result** — after the fix, scan the same lab target again and record whether the finding is gone.

## Severity is a starting point

Treat severity labels as sorting help, not truth. A low-severity information leak on an internet-facing service can matter more than a high-severity issue on an isolated lab VM.

## Keep good notes

Save the before/after reports with your lab notes. The pair — finding, fix, clean retest — is the part worth showing in a portfolio or interview.
