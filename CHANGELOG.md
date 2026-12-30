# Changelog

## 0.1.0 - 2026-12-30

First release.

- `Invoke-ServerAudit`: read-only audit of one or many Windows servers over
  PowerShell remoting, or the local computer directly. Checks stopped
  automatic services, disk space, pending reboot, last installed update and
  waiting updates, uptime, Apache and Tomcat versions, and certificate expiry.
- `Export-ServerAuditReport`: saves findings as CSV, JSON or a single-file
  HTML report with a per-server summary.
- Pester tests for every check, a test that keeps the remote code read-only,
  and Windows integration tests.
- GitHub Actions CI: PSScriptAnalyzer, Pester on Windows PowerShell 5.1,
  PowerShell 7 on Windows and Ubuntu, and a live audit of the Windows runner.
