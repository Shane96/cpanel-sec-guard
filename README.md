# cpanel-sec-guard

**cpanel-sec-guard** (wp_platform_audit.sh) is a lightweight, zero-dependency Bash security auditing and vulnerability monitoring utility engineered for **cPanel/WHM** and shared WordPress hosting servers.

## Key Features
- **Multi-Mode Execution**:
  - --fast: High-frequency (15-minute) rapid check for critical tampering and high-risk vulnerabilities.
  - **Full Audit**: Deep daily scan across cPanel document roots (/home/*/public_html), WordPress core/plugin versions, and permissions.
  - --heartbeat: Scheduled weekly health digest confirming the audit engine is active.
- **Zero External Dependencies**: Uses standard Linux utilities (bash, awk, grep, find, curl, exim).

## Architecture Flow

```mermaid
flowchart LR
    A[Cron Scheduler<br/>15m Fast / Daily Full / Weekly Heartbeat] --> B[wp_platform_audit.sh]
    B --> C1[cPanel Account Discovery]
    B --> C2[WP Core & Plugin CVE Audit]
    B --> C3[Malware & Web Shell Heuristics]
    C1 & C2 & C3 --> D{Findings / Heartbeat?}
    D -->|Alert or Digest| E[Local Exim / SMTP Relay]
    E --> F[SOC / Platform Ops Inbox]
```

## Quick Start & Cron Setup

1. **Deploy the script**:
```bash
git clone https://github.com/Shane96/cpanel-sec-guard.git
cd cpanel-sec-guard
cp wp_platform_audit.sh /usr/local/sbin/wp_platform_audit.sh
chmod 700 /usr/local/sbin/wp_platform_audit.sh
```

2. **Schedule via crontab -e**:
```cron
*/15 * * * * /usr/local/sbin/wp_platform_audit.sh --fast
30 6 * * * /usr/local/sbin/wp_platform_audit.sh
0 9 * * 1 /usr/local/sbin/wp_platform_audit.sh --heartbeat
```

## Security & Sanitization Note
All IP addresses, hostnames, and email addresses in this public repository have been sanitized to RFC 5737 documentation ranges (203.0.113.0/24) and generic placeholders.

## Quick Maintenance Cheatsheet

```bash
# 1. Unlock script before manual upgrade or editing
chattr -i /usr/local/sbin/wp_platform_audit.sh

# 2. Refresh baselines after intentional changes & verify health
/usr/local/sbin/wp_platform_audit.sh --init && /usr/local/sbin/wp_platform_audit.sh --verify

# 3. Re-lock main executable against tampering
chattr +i /usr/local/sbin/wp_platform_audit.sh
```