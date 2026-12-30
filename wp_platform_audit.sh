#!/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Host & WordPress self-healing integrity monitor

ENV_TAG="PROD-WEB"
MAIL_TO="soc-alerts@example.com"
NOC_CC="soc-alerts@example.com"
LOG_FILE="/var/log/wp_platform_audit.log"
STATE_DIR="/var/lib/wp_platform_audit"
mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
QUAR_DIR="/root/quarantine"
MODE="${1:-full}"
NOW=$(date "+%Y-%m-%d %H:%M:%S %Z")
HOST=$(hostname)
IP=$(hostname -I | awk '{print $1}')

ROWS=""; COUNT=0; TOP_SEV="OK"

log_issue() {
    local sev="$1"; local area="$2"; local msg="$3"; local cmd="$4"; local color="#b45309"
    [ "$sev" = "MITIGATED" ] && color="#047857" && [ "$TOP_SEV" = "OK" ] && TOP_SEV="MITIGATED"
    [ "$sev" = "CRITICAL" ] && color="#b91c1c" && TOP_SEV="CRITICAL"
    [ "$sev" = "HIGH" ] && color="#c2410c" && [ "$TOP_SEV" != "CRITICAL" ] && TOP_SEV="HIGH"
    [ "$sev" = "MEDIUM" ] && [ "$TOP_SEV" = "OK" ] && TOP_SEV="MEDIUM"
    COUNT=$((COUNT + 1))
    local hint=""
    [ -n "$cmd" ] && hint="<div style='margin-top:5px;padding:4px 8px;background:#f3f4f6;font-size:11px;color:#374151;'>Check: <code>${cmd}</code></div>"
    ROWS+="<tr><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:90px;vertical-align:top;'><span style='background:${color};color:#fff;padding:2px 7px;border-radius:3px;font-size:11px;font-weight:600;'>${sev}</span></td><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:140px;vertical-align:top;font-weight:600;color:#111827;'>${area}</td><td style='padding:9px;border-bottom:1px solid #e5e7eb;font-family:Consolas,monospace;font-size:12px;color:#1f2937;word-break:break-all;'>${msg}${hint}</td></tr>"
}
ss -tulnp | grep -q "127.0.0.1:3306" || log_issue "CRITICAL" "MariaDB Bind" "MariaDB not bound strictly to 127.0.0.1:3306" "ss -tulnp | grep 3306"
ss -tulnp | grep -qE "0\.0\.0\.0:(3306|111)\b" && log_issue "CRITICAL" "Exposed Port" "Port 3306 or 111 listening on 0.0.0.0" "ss -tulnp | grep -E '3306|111'"

AUTH_SIG=$(sha256sum /root/.ssh/authorized_keys /var/spool/cron/root 2>/dev/null | sha256sum | awk '{print $1}')
if [ ! -f "$STATE_DIR/auth.sha256" ]; then echo "$AUTH_SIG" > "$STATE_DIR/auth.sha256"; else
    [ "$AUTH_SIG" != "$(cat "$STATE_DIR/auth.sha256")" ] && log_issue "CRITICAL" "Auth/Cron Changed" "Modification detected in /root/.ssh/authorized_keys or root crontab" "crontab -l; cat /root/.ssh/authorized_keys"
fi

for USER in $(awk -F'==' '{print $1}' /etc/userdatadomains 2>/dev/null | awk -F': ' '{print $2}' | sort -u); do
    PROCS=$(ps -u "$USER" -o pid,comm,args --no-headers 2>/dev/null | grep -E "\b(nc|ncat|netcat|bash|sh|python|python3|perl|ruby|xmrig|curl|wget)\b" | grep -v "cagefs" | head -n 5)
    [ -n "$PROCS" ] && log_issue "CRITICAL" "Rogue Process" "Suspicious process under user <b>${USER}</b>:<br>${PROCS}" "ps -ef | grep ^${USER}"
done

BAD_OUT=$(ss -tunp state established 2>/dev/null | grep -E "php|httpd|nobody" | grep -vE ":(80|443|53|3306|25|465|587)\b" | head -n 5)
[ -n "$BAD_OUT" ] && log_issue "HIGH" "Outbound Conn" "Unusual outbound connection from web process:<br>${BAD_OUT}" "ss -tunp state established"
SITES=0
for CFG in $(find /home/*/public_html -maxdepth 3 -name "wp-config.php" 2>/dev/null); do
    DIR=$(dirname "$CFG"); TAG=$(echo "$DIR" | tr '/' '_'); SITES=$((SITES + 1)); cd "$DIR" || continue

    UPL_SNAP="$STATE_DIR/upl${TAG}.snap"
    CUR_UPL=$(find wp-content/uploads -type f \( -name "*.php*" -o -name "*.phtml" -o -name "*.sh" \) ! -name "index.php" 2>/dev/null | sort)
    if [ ! -f "$UPL_SNAP" ]; then echo "$CUR_UPL" > "$UPL_SNAP"; else
        NEW_UPL=$(comm -13 "$UPL_SNAP" <(echo "$CUR_UPL") | tr '\n' ' ')
        [ -n "$NEW_UPL" ] && log_issue "HIGH" "New Upload Script" "New PHP/SH file(s) in <b>${DIR}/wp-content/uploads</b>:<br>${NEW_UPL}" "ls -la ${DIR}/wp-content/uploads"
    fi

    DOT_PHP=$(find . -maxdepth 4 -type f -name ".*.php*" 2>/dev/null | tr '\n' ' ')
    [ -n "$DOT_PHP" ] && log_issue "CRITICAL" "Hidden PHP File" "Dot-prefixed PHP file(s) in <b>${DIR}</b>:<br>${DOT_PHP}" "ls -la ${DIR}"

    CFG_SIG=$(sha256sum wp-config.php .htaccess 2>/dev/null | sha256sum | awk '{print $1}')
    if [ ! -f "$STATE_DIR/cfg${TAG}.sha256" ]; then echo "$CFG_SIG" > "$STATE_DIR/cfg${TAG}.sha256"; else
        [ "$CFG_SIG" != "$(cat "$STATE_DIR/cfg${TAG}.sha256")" ] && log_issue "HIGH" "Config Modified" "<b>wp-config.php</b> or <b>.htaccess</b> modified in <b>${DIR}</b>" "ls -la ${DIR}/wp-config.php ${DIR}/.htaccess"
    fi

    DEF_ROLE=$(wp option get default_role --skip-themes --skip-plugins --allow-root 2>/dev/null)
    [ "$DEF_ROLE" = "administrator" ] && log_issue "CRITICAL" "Default Role Hijack" "<b>${DIR}</b> default_role set to administrator" "wp option get default_role --path=${DIR} --allow-root"

    ADMIN_SNAP="$STATE_DIR/admins${TAG}.list"
    CUR_ADMINS=$(wp user list --role=administrator --fields=user_login,user_email --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | sort)
    if [ ! -f "$ADMIN_SNAP" ]; then echo "$CUR_ADMINS" > "$ADMIN_SNAP"; else
        ADDED=$(comm -13 "$ADMIN_SNAP" <(echo "$CUR_ADMINS") | tr '\n' ' ')
        [ -n "$ADDED" ] && log_issue "CRITICAL" "New WP Admin" "New administrator account on <b>${DIR}</b>:<br>${ADDED}" "wp user list --role=administrator --path=${DIR} --allow-root"
    fi

    if [ "$MODE" != "--fast" ]; then
        DIFF=$(wp core verify-checksums --skip-themes --skip-plugins --allow-root 2>&1 | grep "Warning:" | grep -vE "wp-config-sample.php|readme.html|wp-admin/\.htaccess|wp-includes/\.htaccess|wp-includes/index\.php|error_log" | sort | tr '\n' ' ')
        CHK_SIG=$(echo "$DIFF" | sha256sum | awk '{print $1}')
        if [ ! -f "$STATE_DIR/chk${TAG}.sha256" ]; then echo "$CHK_SIG" > "$STATE_DIR/chk${TAG}.sha256"; else
            if [ "$CHK_SIG" != "$(cat "$STATE_DIR/chk${TAG}.sha256")" ] && [ -n "$DIFF" ]; then
                SHORT_DIFF=$(echo "$DIFF" | head -c 600)
                log_issue "HIGH" "Core Checksum" "Core file mismatch changed in <b>${DIR}</b>:<br>${SHORT_DIFF}..." "wp core verify-checksums --path=${DIR} --allow-root"
            fi
        fi
    fi
done

if [ "$MODE" != "--fast" ]; then
    echo "=== Full run: $NOW ===" >> "$LOG_FILE"
    for SVC in cphulkd firewalld; do systemctl is-active --quiet "$SVC" || log_issue "HIGH" "Service Inactive" "Service <b>${SVC}</b> is not running" "systemctl status ${SVC}"; done
    DISK=$(df -h / | awk 'NR==2 {print $5}' | tr -d '%')
    [ -n "$DISK" ] && [ "$DISK" -ge 85 ] && log_issue "MEDIUM" "Disk Usage" "Root filesystem at <b>${DISK}%</b>" "df -h"
fi

[ "$MODE" = "--test" ] && log_issue "HIGH" "Test Alert" "v6.0 Self-Healing alert test from <b>${HOST}</b>." "tail -n 20 /var/log/wp_platform_audit.log"

HEADER_BG="#8b1e1e"; TITLE_TXT="Integrity Alert on ${HOST}"; SUBJ_PREFIX="[${TOP_SEV}][${ENV_TAG}]"; CC_HEADER="Cc: ${NOC_CC}"
if [ "$COUNT" -eq 0 ] && [ "$MODE" = "--heartbeat" ]; then
    COUNT=1; HEADER_BG="#065f46"; TITLE_TXT="Weekly Security Heartbeat - ${HOST}"; SUBJ_PREFIX="[HEALTHY][${ENV_TAG}]"; CC_HEADER="X-Heartbeat: true"
    ROWS="<tr><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:90px;'><span style='background:#059669;color:#fff;padding:2px 7px;border-radius:3px;font-size:11px;font-weight:600;'>HEALTHY</span></td><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:140px;font-weight:600;'>Weekly Check</td><td style='padding:9px;border-bottom:1px solid #e5e7eb;font-size:12px;'>Monitor daemon active. All ${SITES} WordPress sites and OS baselines passed integrity checks.</td></tr>"
fi

if [ "$COUNT" -gt 0 ]; then
    ALERT_HASH=$(echo "$ROWS" | sha256sum | awk '{print $1}')
    LAST_FILE="$STATE_DIR/last_alert.state"; NOW_EPOCH=$(date +%s); SEND_MAIL=1
    if [ "$MODE" != "--test" ] && [ "$MODE" != "--heartbeat" ] && [ -f "$LAST_FILE" ]; then
        PREV_HASH=$(awk '{print $1}' "$LAST_FILE"); PREV_TIME=$(awk '{print $2}' "$LAST_FILE")
        [ "$ALERT_HASH" = "$PREV_HASH" ] && [ $((NOW_EPOCH - PREV_TIME)) -lt 21600 ] && SEND_MAIL=0
    fi
    if [ "$SEND_MAIL" -eq 1 ]; then
        [ "$MODE" != "--test" ] && [ "$MODE" != "--heartbeat" ] && echo "$ALERT_HASH $NOW_EPOCH" > "$LAST_FILE"
        DISK=$(df -h / | awk 'NR==2 {print $5}' | tr -d '%')
        LOAD=$(uptime | awk -F'load average:' '{print $2}' | xargs)
        cat << EOM | /usr/sbin/sendmail -t
To: ${MAIL_TO}
${CC_HEADER}
From: Platform Security Monitor <root@${HOST}>
Subject: ${SUBJ_PREFIX} ${TITLE_TXT} (${IP})
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<html><body style="margin:0;padding:20px;background:#f3f4f6;font-family:Segoe UI,Arial,sans-serif;">
<div style="max-width:660px;margin:0 auto;background:#fff;border-radius:6px;overflow:hidden;border:1px solid #d1d5db;">
<div style="background:${HEADER_BG};color:#fff;padding:15px 20px;"><div style="font-size:11px;letter-spacing:0.8px;opacity:0.85;">PLATFORM SECURITY MONITOR &bull; ${ENV_TAG}</div><h2 style="margin:4px 0 0;font-size:17px;">${TITLE_TXT}</h2></div>
<div style="padding:18px 20px;"><table style="width:100%;background:#f9fafb;border:1px solid #e5e7eb;border-radius:4px;margin-bottom:16px;font-size:12px;" cellpadding="7">
<tr><td><b>Host IP:</b> ${IP}</td><td><b>Timestamp:</b> ${NOW}</td></tr>
<tr><td><b>WordPress Sites:</b> ${SITES}</td><td><b>Disk / Load:</b> ${DISK}% | ${LOAD}</td></tr></table>
<table style="width:100%;border-collapse:collapse;font-size:12px;"><thead><tr style="background:#f3f4f6;text-align:left;"><th style="padding:9px;">Status</th><th style="padding:9px;">Category</th><th style="padding:9px;">Details</th></tr></thead><tbody>${ROWS}</tbody></table>
</div></div></body></html>
EOM
    fi
else
    rm -f "$STATE_DIR/last_alert.state"
    [ "$MODE" != "--fast" ] && echo "Status: OK ($NOW)" >> "$LOG_FILE"
fi
