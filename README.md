# KQL Detections

Microsoft Defender XDR and Sentinel detections, hunting queries, exposure queries and operational checks by Matthew Levorson.

> **Status:** these are drafts or in testing. Only *CVE Exposure and Fix List* is recorded as tested on a live tenant
> (2026-12-14). Review and test everything else before you rely on it.

## Contents

### Detections

| Query | Severity | ATT&CK | Tables |
|---|---|---|---|
| [Mass file encryption or ransom note drop](detections/ransomware-mass-encryption-or-note.kql) | Critical | T1486 | `DeviceFileEvents` |
| [Shadow copy, backup or recovery deletion](detections/ransomware-recovery-deletion.kql) | High | T1490 | `DeviceProcessEvents` |
| [Defender disabled or event logs cleared](detections/ransomware-defense-impairment.kql) | High | T1685, T1685.001, T1685.005, T1688 | `DeviceProcessEvents` |
| [LSASS, SAM or NTDS credential dumping](detections/ransomware-credential-dumping.kql) | High | T1003.001, T1003.002, T1003.003 | `DeviceProcessEvents` |
| [First-seen remote access tool](detections/ransomware-first-seen-remote-access-tool.kql) | Medium | T1219.002 | `DeviceProcessEvents` |
| [Data exfiltration tool execution](detections/ransomware-exfiltration-tool.kql) | Medium | T1567.002, T1048 | `DeviceProcessEvents` |
| [LLM API access from a script or unusual process](detections/llm-api-access-unusual-process.kql) | Medium | T1102, T1071.001, T1059 | `DeviceNetworkEvents` |
| [Nightmare-Eclipse LPE tools and BeigeBurrow agent](detections/nightmare-eclipse-beigeburrow.kql) | High | T1068, T1572, T1071, T1059.003, T1685 | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceEvents` |

#### Indicator matching

Each takes your own list of phishing hosts. All are untested.

| Query | Severity | ATT&CK | Tables |
|---|---|---|---|
| [Safe Links click to a listed phishing host](detections/ioc-safe-links-click.kql) | High | T1566.002, T1204.001 | `UrlClickEvents` |
| [Device connection to a listed phishing host](detections/ioc-device-connection.kql) | High | T1566.002, T1204.001 | `DeviceNetworkEvents` |
| [Mail from a listed phishing domain delivered to an inbox](detections/ioc-mail-delivered.kql) | Medium | T1566 | `EmailEvents` |

#### From nextlayersec-guides

Full notes on logic, false positives, tuning and response are linked from `source` in each `.yml`.

| Query | Severity | ATT&CK | Tables |
|---|---|---|---|
| [Mass file rename — ransomware encryption canary](detections/mass-file-rename-ransomware.kql) | Critical | T1486 | `DeviceFileEvents` |
| [Suspicious LSASS process access](detections/lsass-access-suspicious.kql) | High | T1003.001 | `DeviceEvents` |
| [Entra ID risky sign-in followed by mailbox-rule creation](detections/risky-signin-mailbox-rule.kql) | High | T1078.004, T1564.008, T1098.005 | `OfficeActivity`, `SigninLogs` |
| [Entra ID password spray](detections/entra-password-spray.kql) | High | T1110.003 | `SigninLogs` |
| [RDP from unusual source](detections/rdp-unusual-source.kql) | Medium | T1021.001 | `DeviceLogonEvents` |
| [Scheduled task created or modified by a non-installer process](detections/scheduled-task-by-non-installer.kql) | Medium | T1053.005 | `DeviceProcessEvents` |
| [PowerShell encoded command execution](detections/powershell-encoded-command.kql) | Medium | T1059.001 | `DeviceProcessEvents` |
| [Beacon-like outbound HTTPS to rare destination](detections/beaconing-rare-https.kql) | Medium | T1071.001 | `DeviceNetworkEvents` |
| [rundll32.exe with unusual command line](detections/rundll32-unusual-cmdline.kql) | Medium | T1218.011 | `DeviceProcessEvents` |
| [New Run / RunOnce key written by non-installer process](detections/runkey-persistence.kql) | Medium | T1547.001 | `DeviceRegistryEvents` |
| [Delivered inbound phish — attachment + link to credential harvester on abused free hosting](detections/attachment-link-credential-harvester.kql) | Medium | T1566.001, T1204.002, T1656 | `EmailAttachmentInfo`, `EmailEvents`, `EmailUrlInfo` |

Three of these differ from the original to fix errors that stopped them running: see `changed_from_source` in the
`.yml` for mass file rename, LSASS access and risky sign-in.

### Hunting queries

All are untested.

#### Business email compromise and token theft

From bec-token-theft-lab.

| Query | Tables |
|---|---|
| [One session used from more than one IP](hunting/session-replay.kql) | `SigninLogs`, `AADNonInteractiveUserSignInLogs` |
| [Authentication methods registered](hunting/mfa-method-added.kql) | `AuditLogs` |
| [Inbox rules that forward, redirect, delete or move mail](hunting/inbox-rules.kql) | `OfficeActivity` |

#### Indicator history

Past contact with a listed host, file hash or phone number. There is one query per table, so a missing table fails only its own query.

| Query | ATT&CK | Tables |
|---|---|---|
| [Mail from a listed domain](hunting/ioc-hunt-email-sender.kql) | T1566 | `EmailEvents` |
| [Mail containing a link to a listed host](hunting/ioc-hunt-email-link.kql) | T1566.002 | `EmailUrlInfo`, `EmailEvents` |
| [Safe Links clicks to a listed host](hunting/ioc-hunt-safe-links-click.kql) | T1566.002, T1204.001 | `UrlClickEvents` |
| [Teams messages containing a link to a listed host](hunting/ioc-hunt-teams-link.kql) | T1566.003 | `MessageUrlInfo` |
| [Teams messages from an account in a listed domain](hunting/ioc-hunt-teams-sender.kql) | T1566.003, T1684.001 | `MessageEvents` |
| [Device connections to a listed host](hunting/ioc-hunt-device-connection.kql) | T1566.002, T1204.001 | `DeviceNetworkEvents` |
| [SmartScreen or network protection action on a listed host](hunting/ioc-hunt-smartscreen-block.kql) | T1566.002, T1204.001 | `DeviceEvents` |
| [Files matching a listed hash](hunting/ioc-hunt-file-hash.kql) | T1204.002 | `DeviceFileEvents` |
| [Callback phishing number in an email subject](hunting/callback-number-subject.kql) | T1566.004 | `EmailEvents` |

#### Technique and device triage

Set `Device` at the top of the device triage queries.

| Query | ATT&CK | Tables |
|---|---|---|
| [ClickFix: command pasted into the Run dialog](hunting/clickfix-runmru.kql) | T1204.004, T1059.001 | `DeviceRegistryEvents` |
| [Device triage: Windows Firewall setting changed](hunting/device-triage-firewall-change.kql) | T1686 | `DeviceRegistryEvents` |
| [Device triage: defense changes and remote access tools](hunting/device-triage-defense-and-remote-tools.kql) | T1685, T1686, T1219.002 | `DeviceProcessEvents` |
| [Device triage: remote access and scam page traffic](hunting/device-triage-remote-access-traffic.kql) | T1219.002, T1204.001 | `DeviceNetworkEvents` |

### Exposure queries

These read Defender Vulnerability Management tables, which have no `Timestamp` or `ReportId`, so they
cannot run as custom detection rules.

| Query | Severity | Use |
|---|---|---|
| [CVE exposure and fix list](exposure/cve-exposure-and-fix-list.kql) | Medium | Devices exposed to chosen CVEs, or a sweep above a CVSS floor |
| [CVE exposure by update and OS build](exposure/cve-exposure-by-update-and-build.kql) | Medium | Whether one CVE is a single patch-policy problem or many separate fixes |
| [Daily exploitable CVE sweep](exposure/daily-exploitable-cve-sweep.kql) | High | Every open CVE with a public exploit |
| [Oracle December 2026 CPU exposure](exposure/oracle-dec-2026-cpu-exposure.kql) | High | Oracle Database, VirtualBox and end-of-support Java |

### Operational checks

| Query | Use |
|---|---|
| [Advanced hunting table availability](operations/table-availability-check.kql) | Run first: which tables this tenant has |
| [Daily alert review](operations/daily-alert-review.kql) | Match the last 24 hours of alerts to emails and tickets |

## Layout

Each query is a pair of files with the same name:

- `.kql`: the query, ready to paste into advanced hunting.
- `.yml`: title, severity, ATT&CK IDs, tables, author, version, and the full description with deployment,
  tuning and response notes. `id` and `version` refer to a source draft on detections.ai; `source` links to the
  original file in another repository.

## Using a query

1. In the Defender portal, open **Hunting > Advanced hunting** and run the table availability check. It covers Defender tables only.
   Queries using `SigninLogs`, `AuditLogs` or `OfficeActivity` need a Microsoft Sentinel workspace.
2. Read the query's `.yml` and set the values at the top of the `.kql`, such as `TargetCves`, `sanctioned`,
   `allowedProcesses` or `IocHosts`. The indicator queries ship with placeholder values and find nothing until you replace them. In the RDP query, replace the example `adminSubnets` or it will ignore those ranges.
3. Run it and review the results for known benign activity.
4. For files in `detections/`, create a custom detection rule once the noise is acceptable.

## Reading the results

- **"Failed to resolve table" means not assessed, not clean.** The tenant lacks the license or product.
- **Zero rows is not proof of absence.** Only devices onboarded to Defender are covered.
- License notes in each file reflect the author's understanding when it was written. The availability check
  shows what a given tenant actually has.

## Contributing rules

Keep this repository free of client data: no tenant IDs, client names, hostnames, user accounts or
client-specific allowlists. Do not commit indicators taken from a client case. Keep tuned values in the client's own tenant.

## Credits

- *Shadow copy, backup or recovery deletion* is adapted from the detections.ai Community rule
  "Ransomware Recovery Inhibition via Built-in Utilities".
- *Nightmare-Eclipse LPE tools and BeigeBurrow agent* is credited to detections.ai.
