# Safe local testing checklist

VulnLens is for educational use only. Only scan systems you own or have explicit written permission to test.

## Before you scan

- [ ] Target is your own machine, VM, or lab network
- [ ] You have permission for every host in scope
- [ ] Scope is written down (hosts, ports, time window)
- [ ] You know how to stop the scan quickly

## A safe first run

1. Start a local test target you control, for example a throwaway VM or container on your own network.
2. Scan only that target first and read the full report.
3. Check that findings match what you deliberately configured on the test target.
4. Fix one finding on the test target and re-scan to confirm it disappears.

## Reading results responsibly

- Treat findings as leads to verify manually, not proof of exploitation.
- Note the evidence, affected service, and a fix you can test locally.
- Never use results against third-party systems without authorization.

## After testing

- Shut down or snapshot-reset the lab target.
- Keep reports with your lab notes; do not share details of systems you do not own.
