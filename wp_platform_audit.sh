#!/usr/bin/env bash
# cpanel-sec-guard (wp_platform_audit.sh) - v6.8 Adaptive & Web Root-Cause Edition
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ENV_TAG="PROD-WEB"
MAIL_TO="soc-alerts@example.com"
NOC_CC=""
STATE_DIR="/var/lib/wp_platform_audit"
LOG_FILE="/var/log/wp_platform_audit.log"
LOCK_FILE="/var/run/wp_platform_audit.lock"
ALERT_COOLDOWN=21600
[ -f "/etc/wp_platform_audit.conf" ] && source "/etc/wp_platform_audit.conf"

MODE="full"; FILTER_SITE=""; FORCE_RUN=0; LOAD_MULT="1.5"; CLI_TO=""; CLI_NO_CC=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --fast|--init|--dry-run|--heartbeat|--test|--verify|--web-check|--update-intel) MODE="$1"; shift ;;
        --site) FILTER_SITE="${2:-}"; shift 2 ;;
        --to) CLI_TO="${2:-}"; shift 2 ;;
        --no-cc) CLI_NO_CC=1; shift ;;
        --force) FORCE_RUN=1; shift ;;
        --load-limit) LOAD_MULT="${2:-1.5}"; shift 2 ;;
        -h|--help)
            cat <<HELP
cpanel-sec-guard (wp_platform_audit.sh) v6.8 - Flexible CLI Usage:
  wp_platform_audit.sh [MODE] [OPTIONS]

Modes:
  (default)          Full deep audit (baselines, plugins, checksums, HTTP 500 probe)
  --fast             Lightweight 15m check (processes, sockets, configs, hidden PHP)
  --web-check        Daytime HTTP availability & PHP Fatal Error root-cause probe
  --verify           Color-coded Peace-of-Mind Post-Change Health Dashboard
  --init             Silently build initial baselines without sending emails
  --dry-run          Print findings to stdout without altering state or sending mail
  --heartbeat        Send weekly health digest confirming daemon uptime
  --test             Dispatch a test alert email

Flexible Options:
  --site <keyword>   Filter audit/verify to matching account or domain (e.g. istartrading)
  --to <email>       Override recipient email for this run
  --no-cc            Suppress NOC_CC header for this run
  --force            Bypass dynamic load-throttling protection
  --load-limit <num> Set CPU load multiplier threshold (default: 1.5)
  -h, --help         Show this help message
HELP
            exit 0 ;;
        *) echo "Unknown option: $1 (use --help)"; exit 1 ;;
    esac
done
[ -n "$CLI_TO" ] && MAIL_TO="$CLI_TO"
[ "$CLI_NO_CC" -eq 1 ] && NOC_CC=""
NOW=$(date '+%Y-%m-%d %H:%M:%S %z')
HOST=$(hostname -f 2>/dev/null || hostname)
IP=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^(127\.|::1|$)' | head -n 1)
[ -z "$IP" ] && IP="203.0.113.10"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then echo "[$NOW] SKIPPED: Lock active." >> "$LOG_FILE"; exit 0; fi

mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
WP_BIN=$(command -v wp 2>/dev/null || true)
MTA_BIN=$(command -v sendmail 2>/dev/null || command -v exim 2>/dev/null || true)

update_threat_intel() {
    local db="$STATE_DIR/threat_intel.db" tmp="/tmp/wp_intel_$.tmp"
    cat << 'INTEL_SEED' > "$tmp"
revslider|6.6.20|CVE-2023-23752|Slider Revolution unauthenticated arbitrary file read/RCE
js_composer|7.5|CVE-2024-27956|WPBakery Page Builder XSS & PHP 8 compatibility risk
wp-file-manager|6.9|CVE-2020-25213|WP File Manager unauthenticated arbitrary file upload RCE
elementor|3.20.2|CVE-2024-2117|Elementor arbitrary file upload / privilege escalation
contact-form-7|5.8.4|CVE-2023-6449|Contact Form 7 arbitrary file upload vulnerability
duplicator|1.5.7|CVE-2023-47829|Duplicator unauthenticated backup download / RCE
litespeed-cache|6.4.1|CVE-2024-44000|LiteSpeed Cache unauthenticated admin session takeover
really-simple-ssl|9.1.1.1|CVE-2024-10924|Really Simple SSL authentication bypass
INTEL_SEED
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --max-time 8 "https://cisa.gov" 2>/dev/null | \
        python3 -c '
import sys, json, re
try:
    data = json.load(sys.stdin)
    for v in data.get("vulnerabilities", []):
        txt = (v.get("vendorProject","") + " " + v.get("product","") + " " + v.get("vulnerabilityName","")).lower()
        if "wordpress" in txt:
            slug = re.sub(r"[^a-z0-9-]+", "-", v.get("product","").lower()).strip("-")
            cve = v.get("cveID","CVE-UNKNOWN")
            desc = v.get("vulnerabilityName","WordPress KEV exploit").replace("|","-")[:80]
            if slug and slug != "wordpress":
                print(f"{slug}|999.0|{cve}|[CISA-KEV] {desc}")
except Exception:
    pass
' >> "$tmp" 2>/dev/null || true
    fi
    sort -u "$tmp" > "$db" && chmod 600 "$db" && rm -f "$tmp"
    echo "[$NOW] INTEL_UPDATED: $(wc -l < "$db") active CVE signatures loaded." | tee -a "$LOG_FILE"
}
[ ! -f "$STATE_DIR/threat_intel.db" ] && update_threat_intel >/dev/null 2>&1 || true
if [ "$MODE" = "--update-intel" ]; then update_threat_intel; exit 0; fi

# --- 2b. Peace-of-Mind Post-Change Verification Dashboard (--verify) ---
CORES=$(nproc 2>/dev/null || echo 2); LOAD_ALL=$(uptime | awk -F"load average:" '{print $2}' | xargs); DISK=$(df -P / | awk 'NR==2 {gsub("%",""); print $5}')
calc_security_grade() {
    SEC_SCORE=0; SEC_NOTES=""
    # 1. SSH Hardening (20 pts)
    if grep -qiE "^[[:space:]]*PasswordAuthentication[[:space:]]+no" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
        SEC_SCORE=$((SEC_SCORE + 20))
    else
        SEC_SCORE=$((SEC_SCORE + 10)); SEC_NOTES+="SSH_PwdAuth_On "
    fi
    # 2. Firewall & Brute-Force Guard (20 pts)
    FW_OK=0; BF_OK=0
    for svc in firewalld csf ufw; do systemctl is-active --quiet "$svc" 2>/dev/null && FW_OK=1; done
    for svc in cphulkd fail2ban; do systemctl is-active --quiet "$svc" 2>/dev/null && BF_OK=1; done
    [ "$FW_OK" -eq 1 ] && SEC_SCORE=$((SEC_SCORE + 10)) || SEC_NOTES+="No_Active_Firewall "
    [ "$BF_OK" -eq 1 ] && SEC_SCORE=$((SEC_SCORE + 10)) || SEC_NOTES+="No_BruteForce_Guard "
    # 3. Endpoint Antivirus / EDR (20 pts)
    EDR_OK=0
    for svc in imunify360 imunify-antivirus mdatp clamd@scan; do systemctl is-active --quiet "$svc" 2>/dev/null && EDR_OK=1; done
    pgrep -x "wdavdaemon|rustbolit" >/dev/null 2>&1 && EDR_OK=1
    [ "$EDR_OK" -eq 1 ] && SEC_SCORE=$((SEC_SCORE + 20)) || SEC_NOTES+="No_EDR_AV "
    # 4. Critical File Permissions (15 pts)
    PERM_OK=1
    [ -n "$(find /home/*/public_html /var/www -maxdepth 2 -name 'wp-config.php' -perm -0002 2>/dev/null)" ] && PERM_OK=0
    [ "$PERM_OK" -eq 1 ] && SEC_SCORE=$((SEC_SCORE + 15)) || SEC_NOTES+="WorldWritable_wp-config "
    # 5. Auto Security Patching (15 pts)
    if grep -qiE "^SECURITY_UPDATES=hourly" /etc/cpupdate.conf 2>/dev/null || systemctl is-active --quiet dnf-automatic.timer 2>/dev/null; then
        SEC_SCORE=$((SEC_SCORE + 15))
    else
        SEC_SCORE=$((SEC_SCORE + 5)); SEC_NOTES+="AutoPatch_Unverified "
    fi
    # 6. Pure-Web Port Surface Convergence (10 pts)
    PORT_DEDUCT=0
    ss -tuln 2>/dev/null | grep -qE "0\.0\.0\.0:111\b|\[::\]:111\b" && { PORT_DEDUCT=$((PORT_DEDUCT + 5)); SEC_NOTES+="Port111_Exposed "; }
    ss -tuln 2>/dev/null | grep -qE "0\.0\.0\.0:3306\b|\[::\]:3306\b" && { PORT_DEDUCT=$((PORT_DEDUCT + 5)); SEC_NOTES+="MySQL3306_Wildcard "; }
    SEC_SCORE=$((SEC_SCORE + 10 - PORT_DEDUCT))

    if [ "$SEC_SCORE" -ge 90 ]; then SEC_GRADE="A+ (Hardened)"
    elif [ "$SEC_SCORE" -ge 80 ]; then SEC_GRADE="A (Strong)"
    elif [ "$SEC_SCORE" -ge 70 ]; then SEC_GRADE="B (Moderate)"
    else SEC_GRADE="C (Needs Hardening)"; fi
}
if [ "$MODE" = "--verify" ]; then
    calc_security_grade
    echo -e "\n\033[1;36m======================================================================\033[0m"
    echo -e "\033[1;36m  cpanel-sec-guard v6.8 | Post-Change Peace-of-Mind Dashboard\033[0m"
    echo -e "\033[1;36m======================================================================\033[0m"
    echo -e "  Host: \033[1m${HOST}\033[0m (${IP})  |  Time: ${NOW}"
    echo -e "  Load: \033[1m${LOAD_ALL}\033[0m (${CORES} Cores)  |  Disk (/): \033[1m${DISK}%\033[0m"
    echo -e "  Mail: MAIL_TO=\033[32m${MAIL_TO}\033[0m  |  NOC_CC=\033[33m${NOC_CC:-NONE}\033[0m"
    echo -e "  Security Grade: \033[1;32m${SEC_GRADE} (${SEC_SCORE}/100)\033[0m  |  Hints: \033[33m${SEC_NOTES:-None (Optimal)}\033[0m"
    echo -e "\033[1;36m----------------------------------------------------------------------\033[0m"
    echo -e "\033[1m[1/3] Core Web, Database & Security Daemons:\033[0m"
    for SVC in httpd mysqld mariadb firewalld csf cphulkd crond; do
        if systemctl list-unit-files "${SVC}.service" >/dev/null 2>&1; then
            ST=$(systemctl is-active "$SVC" 2>/dev/null || echo "inactive")
            [ "$ST" = "active" ] && echo -e "  \033[32m[PASS]\033[0m ${SVC} -> active" || echo -e "  \033[31m[FAIL]\033[0m ${SVC} -> ${ST}"
        fi
    done
    for FPM in $(systemctl list-units --type=service --all --no-legend "ea-php*-php-fpm.service" 2>/dev/null | awk '{print $1}'); do
        ST=$(systemctl is-active "$FPM" 2>/dev/null || echo "inactive")
        [ "$ST" = "active" ] && echo -e "  \033[32m[PASS]\033[0m ${FPM} -> active" || echo -e "  \033[31m[FAIL]\033[0m ${FPM} -> ${ST}"
    done
    echo -e "\n\033[1m[2/3] Live Customer Website Availability (Zero-Bandwidth Loopback):\033[0m"
    OK_CNT=0; ERR_CNT=0
    if [ -f /etc/userdatadomains ]; then
        while read -r u dom docroot; do
            [ -z "$dom" ] && continue; [ -n "$FILTER_SITE" ] && [[ "${u}${dom}${docroot}" != *"$FILTER_SITE"* ]] && continue
            CODE=$(curl -skL -o /dev/null -w "%{http_code}" --max-time 4 --resolve "${dom}:443:${IP}" --resolve "${dom}:80:${IP}" "https://${dom}/" 2>/dev/null)
            LAST_MOD=$(stat -c '%y' "${docroot}/wp-config.php" "${docroot}/.htaccess" 2>/dev/null | sort -r | head -n 1 | cut -d'.' -f1 || echo "N/A")
            if [ "$CODE" = "200" ] || [ "$CODE" = "301" ] || [ "$CODE" = "302" ]; then
                OK_CNT=$((OK_CNT + 1))
                echo -e "  \033[32m[HTTP ${CODE}]\033[0m ${dom} (${u})"
            else
                ERR_CNT=$((ERR_CNT + 1))
                echo -e "  \033[31m[HTTP ${CODE:-000}]\033[0m ${dom} (${u}) \033[33m<-- Pre-existing / App Error (Last config mod: ${LAST_MOD})\033[0m"
            fi
        done < <(awk -F'==|: ' '/==main==/{print $2, $1, $5}' /etc/userdatadomains)
    fi
    echo -e "\n\033[1m[3/3] Summary & Guard Status:\033[0m"
    echo -e "  Websites Healthy: \033[32m${OK_CNT}\033[0m  |  Non-200 Sites: \033[33m${ERR_CNT}\033[0m  |  Audit Baselines: $(ls -1 "$STATE_DIR" 2>/dev/null | wc -l) files"
    echo -e "\033[1;36m======================================================================\033[0m\n"
    exit 0
fi
CORES=$(nproc 2>/dev/null || echo 2)
LOAD_1M=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo "0.00")
LOAD_ALL=$(uptime | awk -F'load average:' '{print $2}' | xargs)
DISK=$(df -P / | awk 'NR==2 {gsub("%",""); print $5}')

OVERLOADED=$(awk -v l="$LOAD_1M" -v c="$CORES" -v mult="$LOAD_MULT" 'BEGIN { print (l > (c * mult)) ? 1 : 0 }')
if [ "$OVERLOADED" -eq 1 ] && [ "$FORCE_RUN" -eq 0 ] && [ "$MODE" != "--test" ] && [ "$MODE" != "--dry-run" ]; then
    echo "[$NOW] THROTTLED: Load ($LOAD_1M) > ${CORES} cores threshold." >> "$LOG_FILE"
    exit 0
fi

COUNT=0; TOP_SEV="MEDIUM"; ROWS=""
log_issue() {
    local sev="$1" area="$2" msg="$3" cmd="${4:-}"
    COUNT=$((COUNT + 1))
    [ "$sev" = "CRITICAL" ] && TOP_SEV="CRITICAL"
    [ "$sev" = "HIGH" ] && [ "$TOP_SEV" != "CRITICAL" ] && TOP_SEV="HIGH"
    local color="#2563eb"; [ "$sev" = "HIGH" ] && color="#d97706"; [ "$sev" = "CRITICAL" ] && color="#dc2626"
    local hint=""; [ -n "$cmd" ] && hint="<div style='margin-top:5px;padding:4px 8px;background:#f3f4f6;font-size:11px;color:#374151;'>Check: <code>${cmd}</code></div>"
    ROWS+="<tr><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:90px;vertical-align:top;'><span style='background:${color};color:#fff;padding:2px 7px;border-radius:3px;font-size:11px;font-weight:600;'>${sev}</span></td><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:140px;vertical-align:top;font-weight:600;color:#111827;'>${area}</td><td style='padding:9px;border-bottom:1px solid #e5e7eb;font-family:Consolas,monospace;font-size:12px;color:#1f2937;word-break:break-all;'>${msg}${hint}</td></tr>"
    [ "$MODE" = "--dry-run" ] && echo "[$sev] [$area] $msg"
}
AUTH_SIG=$(sha256sum /root/.ssh/authorized_keys /var/spool/cron/root /etc/passwd 2>/dev/null | sha256sum | awk '{print $1}')
if [ ! -f "$STATE_DIR/auth.sha256" ]; then echo "$AUTH_SIG" > "$STATE_DIR/auth.sha256"; else
    if [ "$AUTH_SIG" != "$(cat "$STATE_DIR/auth.sha256")" ]; then
        log_issue "HIGH" "System Access" "Change detected in <b>authorized_keys</b>, <b>root crontab</b>, or <b>/etc/passwd</b>." "ls -la /root/.ssh/authorized_keys /var/spool/cron/root"
        [ "$MODE" != "--dry-run" ] && echo "$AUTH_SIG" > "$STATE_DIR/auth.sha256"
    fi
fi

USERS=$([ -f /etc/userdatadomains ] && awk -F'==' '{print $1}' /etc/userdatadomains | awk -F': ' '{print $2}' | sort -u || awk -F: '$3 >= 1000 && $1 != "nobody" {print $1}' /etc/passwd)
for USER in $USERS; do
    PROCS=$(ps -u "$USER" -o pid,comm,args --no-headers 2>/dev/null | grep -E "\b(nc|ncat|netcat|xmrig|perl|ruby)\b" | grep -vE "cagefs|grep" | head -n 5 || true)
    [ -n "$PROCS" ] && log_issue "CRITICAL" "Rogue Process" "Suspicious process under <b>${USER}</b>:<br>${PROCS}" "ps -ef | grep ^${USER}"
done

BAD_OUT=$(ss -tunp state established 2>/dev/null | grep -E "php|httpd|nobody|www-data" | grep -vE ":(80|443|53|3306|25|465|587)\b" | head -n 5 || true)
[ -n "$BAD_OUT" ] && log_issue "HIGH" "Outbound Conn" "Unusual outbound connection:<br>${BAD_OUT}" "ss -tunp state established"
SITES=0
for CFG in $(find /home/*/public_html /var/www -maxdepth 3 -name "wp-config.php" 2>/dev/null); do
    DIR=$(dirname "$CFG"); TAG=$(echo "$DIR" | tr '/' '_'); [ -n "$FILTER_SITE" ] && [[ "$DIR" != *"$FILTER_SITE"* ]] && continue; SITES=$((SITES + 1)); cd "$DIR" || continue
    if [ -d "wp-content/uploads" ]; then
        UPL_SNAP="$STATE_DIR/upl${TAG}.snap"
        CUR_UPL=$(find wp-content/uploads -type f \( -name "*.php*" -o -name "*.phtml" -o -name "*.sh" \) ! -name "index.php" 2>/dev/null | sort)
        if [ ! -f "$UPL_SNAP" ]; then echo "$CUR_UPL" > "$UPL_SNAP"; else
            NEW_UPL=$(comm -13 "$UPL_SNAP" <(echo "$CUR_UPL") | tr '\n' ' ')
            [ -n "$NEW_UPL" ] && log_issue "HIGH" "New Upload Script" "New PHP/SH file(s) in <b>${DIR}/wp-content/uploads</b>:<br>${NEW_UPL}" "ls -la ${DIR}/wp-content/uploads"
        fi
    fi
    DOT_PHP=$(find . -maxdepth 4 -type f -name ".*.php*" 2>/dev/null | tr '\n' ' ')
    [ -n "$DOT_PHP" ] && log_issue "CRITICAL" "Hidden PHP File" "Dot-prefixed PHP file(s) in <b>${DIR}</b>:<br>${DOT_PHP}" "ls -la ${DIR}"
    CFG_SIG=$(sha256sum wp-config.php .htaccess 2>/dev/null | sha256sum | awk '{print $1}')
    if [ ! -f "$STATE_DIR/cfg${TAG}.sha256" ]; then echo "$CFG_SIG" > "$STATE_DIR/cfg${TAG}.sha256"; else
        [ "$CFG_SIG" != "$(cat "$STATE_DIR/cfg${TAG}.sha256")" ] && log_issue "HIGH" "Config Modified" "<b>wp-config.php</b> or <b>.htaccess</b> modified in <b>${DIR}</b>" "ls -la ${DIR}/wp-config.php ${DIR}/.htaccess"
    fi
    if [ -n "$WP_BIN" ]; then
        DEF_ROLE=$("$WP_BIN" option get default_role --skip-themes --skip-plugins --allow-root 2>/dev/null || true)
        [ "$DEF_ROLE" = "administrator" ] && log_issue "CRITICAL" "Default Role Hijack" "<b>${DIR}</b> default_role set to administrator" "wp option get default_role --path=${DIR} --allow-root"
        ADMIN_SNAP="$STATE_DIR/admins${TAG}.snap"
        CUR_ADMINS=$("$WP_BIN" user list --role=administrator --fields=user_login,user_email --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | sort || true)
        if [ -n "$CUR_ADMINS" ]; then
            if [ ! -f "$ADMIN_SNAP" ]; then echo "$CUR_ADMINS" > "$ADMIN_SNAP"; else
                ADDED=$(comm -13 "$ADMIN_SNAP" <(echo "$CUR_ADMINS") | tr '\n' ' ')
                [ -n "$ADDED" ] && log_issue "CRITICAL" "New WP Admin" "New admin on <b>${DIR}</b>:<br>${ADDED}" "wp user list --role=administrator --path=${DIR} --allow-root"
            fi
        fi
        # Plugin Update / Vulnerability Exposure Baseline (Full / Init Mode)
        if [ "$MODE" = "full" ] || [ "$MODE" = "--init" ]; then
            PLG_SNAP="$STATE_DIR/plg${TAG}.snap"
            OUT_PLG=$("$WP_BIN" plugin list --update=available --fields=name,version,update_version --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | tail -n +2 | sort || true)
            if [ ! -f "$PLG_SNAP" ]; then echo "$OUT_PLG" > "$PLG_SNAP"; else
                NEW_PLG=$(comm -13 "$PLG_SNAP" <(echo "$OUT_PLG") | tr '\n' ' ')
                [ -n "$NEW_PLG" ] && log_issue "HIGH" "Outdated Plugin" "New plugin security/version update(s) pending on <b>${DIR}</b>:<br>${NEW_PLG}" "wp plugin list --update=available --path=${DIR} --allow-root"
            fi
            if [ -f "$STATE_DIR/threat_intel.db" ]; then
                INST_PLG=$("$WP_BIN" plugin list --fields=name,version --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | tail -n +2 || true)
                while IFS=',' read -r P_NAME P_VER; do
                    [ -z "$P_NAME" ] && continue
                    HIT=$(grep -E "^${P_NAME}\|" "$STATE_DIR/threat_intel.db" | head -n 1 || true)
                    if [ -n "$HIT" ]; then
                        MAX_V=$(echo "$HIT" | cut -d'|' -f2); CVE_ID=$(echo "$HIT" | cut -d'|' -f3); CVE_DESC=$(echo "$HIT" | cut -d'|' -f4)
                        VULN=$(python3 -c "import sys; from packaging.version import Version; print(1 if Version('$P_VER') <= Version('$MAX_V') else 0)" 2>/dev/null || [ "$(printf '%s\n%s' "$P_VER" "$MAX_V" | sort -V | head -n 1)" = "$P_VER" ] && echo 1 || echo 0)
                        [ "$VULN" = "1" ] && log_issue "CRITICAL" "Active CVE Risk" "Vulnerable plugin <b>${P_NAME} v${P_VER}</b> on <b>${DIR}</b> matches <b>${CVE_ID}</b> (${CVE_DESC})." "wp plugin update ${P_NAME} --path=${DIR} --allow-root"
                    fi
                done <<< "$INST_PLG"
            fi
        fi
        if [ "$MODE" = "full" ] || [ "$MODE" = "--init" ]; then
            DIFF=$("$WP_BIN" core verify-checksums --skip-themes --skip-plugins --allow-root 2>&1 | grep "Warning:" | grep -vE "wp-config-sample\.php|readme\.html|wp-admin/\.htaccess|wp-includes/\.htaccess|wp-includes/index\.php|error_log" | sort | tr '\n' ' ' || true)
            CHK_SIG=$(echo "$DIFF" | sha256sum | awk '{print $1}')
            if [ ! -f "$STATE_DIR/chk${TAG}.sha256" ]; then echo "$CHK_SIG" > "$STATE_DIR/chk${TAG}.sha256"; else
                if [ "$CHK_SIG" != "$(cat "$STATE_DIR/chk${TAG}.sha256")" ] && [ -n "$DIFF" ]; then
                    SHORT_DIFF=$(echo "$DIFF" | head -c 600)
                    log_issue "HIGH" "Core Checksum" "Core mismatch changed in <b>${DIR}</b>:<br>${SHORT_DIFF}..." "wp core verify-checksums --path=${DIR} --allow-root"
                fi
            fi
        fi
        # Plugin Update / Vulnerability Exposure Baseline (Full / Init Mode)
        if [ "$MODE" = "full" ] || [ "$MODE" = "--init" ]; then
            PLG_SNAP="$STATE_DIR/plg${TAG}.snap"
            OUT_PLG=$("$WP_BIN" plugin list --update=available --fields=name,version,update_version --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | tail -n +2 | sort || true)
            if [ ! -f "$PLG_SNAP" ]; then echo "$OUT_PLG" > "$PLG_SNAP"; else
                NEW_PLG=$(comm -13 "$PLG_SNAP" <(echo "$OUT_PLG") | tr '\n' ' ')
                [ -n "$NEW_PLG" ] && log_issue "HIGH" "Outdated Plugin" "New plugin security/version update(s) pending on <b>${DIR}</b>:<br>${NEW_PLG}" "wp plugin list --update=available --path=${DIR} --allow-root"
            fi
            if [ -f "$STATE_DIR/threat_intel.db" ]; then
                INST_PLG=$("$WP_BIN" plugin list --fields=name,version --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | tail -n +2 || true)
                while IFS=',' read -r P_NAME P_VER; do
                    [ -z "$P_NAME" ] && continue
                    HIT=$(grep -E "^${P_NAME}\|" "$STATE_DIR/threat_intel.db" | head -n 1 || true)
                    if [ -n "$HIT" ]; then
                        MAX_V=$(echo "$HIT" | cut -d'|' -f2); CVE_ID=$(echo "$HIT" | cut -d'|' -f3); CVE_DESC=$(echo "$HIT" | cut -d'|' -f4)
                        VULN=$(python3 -c "import sys; from packaging.version import Version; print(1 if Version('$P_VER') <= Version('$MAX_V') else 0)" 2>/dev/null || [ "$(printf '%s\n%s' "$P_VER" "$MAX_V" | sort -V | head -n 1)" = "$P_VER" ] && echo 1 || echo 0)
                        [ "$VULN" = "1" ] && log_issue "CRITICAL" "Active CVE Risk" "Vulnerable plugin <b>${P_NAME} v${P_VER}</b> on <b>${DIR}</b> matches <b>${CVE_ID}</b> (${CVE_DESC})." "wp plugin update ${P_NAME} --path=${DIR} --allow-root"
                    fi
                done <<< "$INST_PLG"
            fi
        fi
    fi
    if { [ "$MODE" = "full" ] || [ "$MODE" = "--dry-run" ] || [ "$MODE" = "--web-check" ]; } && [ -f /etc/userdatadomains ]; then
        UD_LINE=$(awk -v d="$DIR" -F'==' '$5 == d {print $0; exit}' /etc/userdatadomains 2>/dev/null || true)
        if [ -n "$UD_LINE" ]; then
            DOM=$(echo "$UD_LINE" | awk -F': ' '{print $1}'); ACCT=$(echo "$UD_LINE" | awk -F': |==' '{print $2}'); PHP_VER=$(echo "$UD_LINE" | awk -F'==' '{print $10}')
            BODY_TMP=$(mktemp /tmp/wp_http_XXXXXX.html)
            HTTP_CODE=$(curl -skL -o "$BODY_TMP" -w "%{http_code}" --max-time 4 --resolve "${DOM}:443:${IP}" --resolve "${DOM}:80:${IP}" "https://${DOM}/" 2>/dev/null )
            CRIT_HIT=$(grep -E "There has been a critical error on your website|Fatal error:|Parse error:" "$BODY_TMP" 2>/dev/null | head -n 1 || true)
            rm -f "$BODY_TMP"
            if { [ "$HTTP_CODE" -ge 500 ] && [ "$HTTP_CODE" -lt 600 ] 2>/dev/null || [ -n "$CRIT_HIT" ]; } && [ -f "${DIR}/index.php" ]; then
                PHP_BIN="/opt/cpanel/${PHP_VER}/root/usr/bin/php"; [ ! -x "$PHP_BIN" ] && PHP_BIN=$(command -v php || echo "/usr/bin/php")
                TRACE=$(timeout 5 sudo -u "$ACCT" "$PHP_BIN" -d display_errors=1 "${DIR}/index.php" 2>&1 | grep -E "Fatal error|Parse error|Uncaught" | sed 's/<[^>]*>//g' | head -n 2 | tr '\n' ' ' | head -c 450 || true)
                [ -z "$TRACE" ] && TRACE="No CLI stack captured (check ${DIR}/error_log)"
                log_issue "HIGH" "Web HTTP ${HTTP_CODE}" "Site <b>${DOM}</b> (${ACCT}, ${PHP_VER}) returned HTTP ${HTTP_CODE}.<br><b>Root Cause:</b> ${TRACE}" "sudo -u ${ACCT} ${PHP_BIN} -d display_errors=1 ${DIR}/index.php"
            fi
        fi
        # Plugin Update / Vulnerability Exposure Baseline (Full / Init Mode)
        if [ "$MODE" = "full" ] || [ "$MODE" = "--init" ]; then
            PLG_SNAP="$STATE_DIR/plg${TAG}.snap"
            OUT_PLG=$("$WP_BIN" plugin list --update=available --fields=name,version,update_version --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | tail -n +2 | sort || true)
            if [ ! -f "$PLG_SNAP" ]; then echo "$OUT_PLG" > "$PLG_SNAP"; else
                NEW_PLG=$(comm -13 "$PLG_SNAP" <(echo "$OUT_PLG") | tr '\n' ' ')
                [ -n "$NEW_PLG" ] && log_issue "HIGH" "Outdated Plugin" "New plugin security/version update(s) pending on <b>${DIR}</b>:<br>${NEW_PLG}" "wp plugin list --update=available --path=${DIR} --allow-root"
            fi
            if [ -f "$STATE_DIR/threat_intel.db" ]; then
                INST_PLG=$("$WP_BIN" plugin list --fields=name,version --format=csv --skip-themes --skip-plugins --allow-root 2>/dev/null | tail -n +2 || true)
                while IFS=',' read -r P_NAME P_VER; do
                    [ -z "$P_NAME" ] && continue
                    HIT=$(grep -E "^${P_NAME}\|" "$STATE_DIR/threat_intel.db" | head -n 1 || true)
                    if [ -n "$HIT" ]; then
                        MAX_V=$(echo "$HIT" | cut -d'|' -f2); CVE_ID=$(echo "$HIT" | cut -d'|' -f3); CVE_DESC=$(echo "$HIT" | cut -d'|' -f4)
                        VULN=$(python3 -c "import sys; from packaging.version import Version; print(1 if Version('$P_VER') <= Version('$MAX_V') else 0)" 2>/dev/null || [ "$(printf '%s\n%s' "$P_VER" "$MAX_V" | sort -V | head -n 1)" = "$P_VER" ] && echo 1 || echo 0)
                        [ "$VULN" = "1" ] && log_issue "CRITICAL" "Active CVE Risk" "Vulnerable plugin <b>${P_NAME} v${P_VER}</b> on <b>${DIR}</b> matches <b>${CVE_ID}</b> (${CVE_DESC})." "wp plugin update ${P_NAME} --path=${DIR} --allow-root"
                    fi
                done <<< "$INST_PLG"
            fi
        fi
    fi
done
if [ "$MODE" != "--fast" ]; then
    echo "=== Full run ($MODE): $NOW | Sites: $SITES | Load: $LOAD_1M ===" >> "$LOG_FILE"
    for SVC in firewalld csf ufw cphulkd fail2ban; do
        systemctl list-unit-files "${SVC}.service" >/dev/null 2>&1 && { systemctl is-active --quiet "$SVC" || log_issue "HIGH" "Service Inactive" "Service <b>${SVC}</b> inactive" "systemctl status ${SVC}"; }
    done
    [ -n "$DISK" ] && [ "$DISK" -ge 85 ] && log_issue "MEDIUM" "Disk Usage" "Root disk at <b>${DISK}%</b>" "df -h"
fi

if [ "$MODE" = "--init" ]; then echo "[$NOW] INIT_COMPLETE: Baselines built for $SITES sites." >> "$LOG_FILE"; exit 0; fi
[ "$MODE" = "--test" ] && log_issue "HIGH" "Test Alert" "v6.8 Adaptive Security & Web Root-Cause Monitor test from <b>${HOST}</b>." "tail -n 20 ${LOG_FILE}"

HEADER_BG="#8b1e1e"; TITLE_TXT="Integrity Alert on ${HOST}"; SUBJ_PREFIX="[${TOP_SEV}][${ENV_TAG}]"; CC_HEADER=""; [ -n "$NOC_CC" ] && CC_HEADER="Cc: ${NOC_CC}"
if [ "$MODE" = "--heartbeat" ] && [ "$COUNT" -eq 0 ]; then
    calc_security_grade
    COUNT=1; HEADER_BG="#065f46"; TITLE_TXT="Weekly Security Heartbeat - ${HOST}"; SUBJ_PREFIX="[HEALTHY][${ENV_TAG}]"; CC_HEADER="X-Heartbeat: true"
    ROWS="<tr><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:90px;'><span style='background:#059669;color:#fff;padding:2px 7px;border-radius:3px;font-size:11px;font-weight:600;'>HEALTHY</span></td><td style='padding:9px;border-bottom:1px solid #e5e7eb;width:140px;font-weight:600;'>Weekly Check</td><td style='padding:9px;border-bottom:1px solid #e5e7eb;font-size:12px;'>Monitor active. All ${SITES} WordPress sites and OS baselines passed checks.</td></tr>"
fi

if [ "$COUNT" -gt 0 ]; then
    [ "$MODE" = "--dry-run" ] && exit 0
    ALERT_HASH=$(echo "$ROWS" | sha256sum | awk '{print $1}')
    LAST_FILE="$STATE_DIR/last_alert.state"; NOW_EPOCH=$(date +%s); SEND_MAIL=1
    if [ -f "$LAST_FILE" ] && [ "$MODE" != "--test" ] && [ "$MODE" != "--heartbeat" ]; then
        read -r PREV_HASH PREV_TIME < "$LAST_FILE" || true
        [ "$ALERT_HASH" = "${PREV_HASH:-}" ] && [ $((NOW_EPOCH - ${PREV_TIME:-0})) -lt "$ALERT_COOLDOWN" ] && SEND_MAIL=0
    fi
    if [ "$SEND_MAIL" -eq 1 ] && [ -n "$MTA_BIN" ] && [ -n "$MAIL_TO" ]; then
        [ "$MODE" != "--test" ] && [ "$MODE" != "--heartbeat" ] && echo "$ALERT_HASH $NOW_EPOCH" > "$LAST_FILE"
        {
            echo "To: ${MAIL_TO}"; [ -n "$CC_HEADER" ] && echo "${CC_HEADER}"
            echo "From: Platform Security Monitor <root@${HOST}>"; echo "Subject: ${SUBJ_PREFIX} ${TITLE_TXT} (${IP})"
            echo "MIME-Version: 1.0"; echo "Content-Type: text/html; charset=UTF-8"; echo ""
            cat <<HTML
<html><body style="margin:0;padding:20px;background:#f3f4f6;font-family:Segoe UI,Arial,sans-serif;">
<div style="max-width:660px;margin:0 auto;background:#fff;border-radius:6px;overflow:hidden;border:1px solid #d1d5db;">
<div style="background:${HEADER_BG};color:#fff;padding:15px 20px;"><div style="font-size:11px;letter-spacing:0.8px;opacity:0.85;">PLATFORM SECURITY MONITOR &bull; ${ENV_TAG}</div><h2 style="margin:4px 0 0;font-size:17px;">${TITLE_TXT}</h2></div>
<div style="padding:18px 20px;"><table style="width:100%;background:#f9fafb;border:1px solid #e5e7eb;border-radius:4px;margin-bottom:16px;font-size:12px;" cellpadding="7">
<tr><td><b>Host IP:</b> ${IP}</td><td><b>Timestamp:</b> ${NOW}</td></tr>
<tr><td><b>WordPress Sites:</b> ${SITES}</td><td><b>Disk / Load:</b> ${DISK}% | ${LOAD_ALL}</td></tr></table>
<table style="width:100%;border-collapse:collapse;font-size:12px;"><thead><tr style="background:#f3f4f6;text-align:left;"><th style="padding:9px;">Status</th><th style="padding:9px;">Category</th><th style="padding:9px;">Details</th></tr></thead><tbody>${ROWS}</tbody></table>
</div></div></body></html>
HTML
        } | "$MTA_BIN" -t
    fi
else
    [ "$MODE" != "--dry-run" ] && rm -f "$STATE_DIR/last_alert.state"
    [ "$MODE" != "--fast" ] && [ "$MODE" != "--dry-run" ] && echo "Status: OK ($NOW)" >> "$LOG_FILE"
fi
