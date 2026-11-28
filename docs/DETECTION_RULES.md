# Detection rule format

The bundled catalog uses YAML in its JSON-compatible representation. PyYAML safe-loads it. The editor accepts a JSON object and requires incrementing its version. Enable/disable is independent of the definition. The syntax is Sigma-inspired.

Each rule defines id, title, source, field, op, value, severity, confidence (0–100), version, window (1–86400 seconds), threshold (1–100), group, technique and false_positive. Operators are eq, gte and case-insensitive regex. Regex evaluation has a 5 ms timeout and searches at most 8,192 characters. Optional exceptions are exact-match field/value maps. The rule tester runs the predicate against one sample. The ingestion engine evaluates the threshold and grouping across up to 250 indexed candidate events.

Sources match a category or action unless a rule selects the Windows event-code set or the normalized SSH channel. Grouping uses IP, hostname, username or asset ID. The spray rule counts distinct usernames. The successful-login correlation separately requires five earlier failures in 600 seconds for the same source IP and account. Alerts contain evidence IDs and may aggregate repeat matches. Suppressed groups retain repeated evidence.

Mappings use a curated subset of [ATT&CK Enterprise v20.1](https://attack.mitre.org/resources/versions/). The observed indicators require analyst validation. Some legitimate administrative activity can produce the same telemetry.

| Rule | Trigger | Required normalized telemetry | Threshold | Likely false positives |
| --- | --- | --- | --- | --- |
| windows-failures | Windows login failures | windows | 5 | Administrative maintenance or audit configuration changes |
| ssh-failures | Repeated SSH login failures | ssh | 5 | User mistakes, shared gateways or expected logins |
| password-spray | Failures across multiple accounts | auth | 5 | User mistakes, shared gateways or expected logins |
| night-login | Successful login during 00:00–04:59 UTC | auth | 1 | User mistakes, shared gateways or expected logins |
| privileged-login | Privileged account authenticated | auth | 1 | User mistakes, shared gateways or expected logins |
| win-log-clear | Windows Security log cleared | windows | 1 | Administrative maintenance or audit configuration changes |
| win-account-create | Windows user account created | windows | 1 | Administrative maintenance or audit configuration changes |
| win-account-delete | Windows user account deleted | windows | 1 | Administrative maintenance or audit configuration changes |
| win-global-group | Global security group membership added | windows | 1 | Administrative maintenance or audit configuration changes |
| win-local-group | Local security group membership added | windows | 1 | Administrative maintenance or audit configuration changes |
| win-task | Scheduled task registered | windows | 1 | Administrative maintenance or audit configuration changes |
| win-task-update | Scheduled task updated | windows | 1 | Administrative maintenance or audit configuration changes |
| win-service-system | Service installation in System log | windows | 1 | Administrative maintenance or audit configuration changes |
| win-service-security | Service installation in Security log | windows | 1 | Administrative maintenance or audit configuration changes |
| win-audit-policy | Windows audit policy changed | windows | 1 | Administrative maintenance or audit configuration changes |
| win-powershell | PowerShell recorded encoded-command marker | powershell | 1 | Authorized operations or monitoring |
| win-script-host | Windows script host process started | process_create | 1 | Authorized operations or monitoring |
| win-account-lock | Windows account locked out | windows | 1 | Administrative maintenance or audit configuration changes |
| win-password-reset | Windows password reset attempted | windows | 1 | Administrative maintenance or audit configuration changes |
| win-time-change | Windows system time changed | windows | 1 | Administrative maintenance or audit configuration changes |
| win-log-shutdown | Windows event logging service stopped | windows | 1 | Administrative maintenance or audit configuration changes |
| linux-sudo | Linux sudo command logged | linux | 1 | Authorized operations or monitoring |
| linux-sudo-fail | Linux sudo authorization failed | linux | 1 | Authorized operations or monitoring |
| linux-account | Linux account-management activity | linux | 1 | Authorized operations or monitoring |
| web-sql | SQL injection marker in HTTP request | web | 1 | Legitimate requests or authorized testing |
| web-script | Script markup in HTTP request | web | 1 | Legitimate requests or authorized testing |
| web-traversal | Traversal indicator in HTTP request | web | 1 | Legitimate requests or authorized testing |
| web-method | Unusual HTTP method | web | 1 | Legitimate requests or authorized testing |
| web-unauthorized | Repeated HTTP 401 responses | web | 5 | Legitimate requests or authorized testing |
| web-server-errors | Repeated HTTP 5xx responses | web | 8 | Legitimate requests or authorized testing |
| web-sensitive | Sensitive path requested | web | 1 | Legitimate requests or authorized testing |
| network-denies | Repeated denied firewall connections | firewall | 8 | Authorized operations or monitoring |

The local IOC matcher compares IP, domain or SHA-256 values against the local list. Evidence can reflect shared infrastructure or stale intelligence. The correlation and local IOC matcher are built-in policies and configured in code.
