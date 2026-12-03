#!/usr/bin/env bash
# shellcheck disable=SC2034
# Тесты dual-stack (IPv4-only / IPv6-only / Dual-stack) для lib/ssh.sh:
#   _net_have_ipv6 (через NET_FORCE_IPV6), firewall_apply ставит IPV6=yes/no по реальному стеку.
# Заглушки systemctl/ufw/ss — из tests/ssh/stubs. Реальные /etc не меняются.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); MOD="$ROOT/lib/ssh.sh"
PASS=0; FAIL=0; FAILED=()
ETC_SUMS=$(sha256sum /etc/default/ufw 2>/dev/null)
cleanup(){ :; }
trap cleanup EXIT

new_env(){ # свежая песочница: $T
  T=$(mktemp -d); mkdir -p "$T/stub" "$T/sshd_config.d" "$T/root/.ssh" "$T/f2b/jail.d"
  : > "$T/log"; printf 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n' > "$T/ufw"
  printf 'Include %s/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n' "$T" > "$T/sshd_config"
  export STUB_DIR="$T/stub" STUB_LOG="$T/log" SSHD_CONFIG="$T/sshd_config" SSHD_DROPIN_DIR="$T/sshd_config.d" \
    SSH_AUTHKEYS="$T/root/.ssh/authorized_keys" SSH_AUTH_LOG="$T/auth.log" UFW_DEFAULTS_FILE="$T/ufw" \
    F2B_JAIL_FILE="$T/f2b/jail.d/sshd-vpn-setup.local" F2B_WAIT=5 PATH="$HERE/../ssh/stubs:$PATH"
  unset SSH_CONNECTION SSH_CLIENT NET_FORCE_IPV6
}
mod(){ # запуск функции модуля в среде install.sh
  ( set -Eeuo pipefail
    c_ok=""; c_err=""; c_warn=""; c_no=""
    step(){ echo "STEP $*"; }; warn(){ echo "WARN $*"; }; die(){ echo "DIE $*"; exit 1; }
    ask(){ :; }
    trap 'die "ERR-TRAP line $LINENO: $BASH_COMMAND"' ERR
    # shellcheck source=/dev/null
    source "$MOD"
    "$@" ) 2>&1
}
ok(){ PASS=$((PASS+1)); echo "PASS  $1"; }
bad(){ FAIL=$((FAIL+1)); FAILED+=("$1"); echo "FAIL  $1"; echo "      out: ${OUT//$'\n'/ | }"; }
check(){ local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
has(){ grep -qF -- "$2" <<<"$1"; }
inlog(){ grep -qF -- "$1" "$T/log"; }

# ---------------- _net_have_ipv6 ----------------
new_env
OUT=$(NET_FORCE_IPV6=1 mod _net_have_ipv6); RC=$?
check "ipv6: NET_FORCE_IPV6=1 → возвращает 0 (IPv6 есть)" eval '[ "$RC" = 0 ]'
OUT=$(NET_FORCE_IPV6=0 mod _net_have_ipv6); RC=$?
check "ipv6: NET_FORCE_IPV6=0 → возвращает 1 (IPv6 нет)" eval '[ "$RC" = 1 ]'

# ---------------- firewall_apply: IPv4-only (IPV6=no) ----------------
new_env; echo 'Port 22' >> "$SSHD_CONFIG"; echo '80/tcp mine' > "$STUB_DIR/ufw_rules"
OUT=$(SSH_CONNECTION="203.0.113.5 50000 198.51.100.1 2222" NET_FORCE_IPV6=0 mod firewall_apply 443 8443); RC=$?
R=$(cat "$STUB_DIR/ufw_rules")
check "firewall IPv4-only: IPV6=no в /etc/default/ufw, правила SSH+VPN созданы, enable вызван" \
  eval '[ "$RC" = 0 ] && grep -qx IPV6=no "$UFW_DEFAULTS_FILE" && has "$R" "22/tcp ssh" && has "$R" "443/tcp vpn-setup" && inlog "ufw --force enable"'
check "firewall IPv4-only: вывод содержит 'IPv6: off'" eval 'has "$OUT" "IPv6: off"'

# ---------------- firewall_apply: IPv6-only / Dual-stack (IPV6=yes) ----------------
new_env; echo 'Port 22' >> "$SSHD_CONFIG"; echo '80/tcp mine' > "$STUB_DIR/ufw_rules"
OUT=$(SSH_CONNECTION="2001:db8::5 50000 2001:db8::1 2222" NET_FORCE_IPV6=1 mod firewall_apply 443 8443); RC=$?
R=$(cat "$STUB_DIR/ufw_rules")
check "firewall Dual-stack: IPV6=yes в /etc/default/ufw, правила SSH+VPN созданы, enable вызван" \
  eval '[ "$RC" = 0 ] && grep -qx IPV6=yes "$UFW_DEFAULTS_FILE" && has "$R" "22/tcp ssh" && has "$R" "443/tcp vpn-setup" && inlog "ufw --force enable"'
check "firewall Dual-stack: вывод содержит 'IPv6: on (UFW IPV6=yes)'" eval 'has "$OUT" "IPv6: on (UFW IPV6=yes)"'
check "firewall Dual-stack: чужое правило 80 сохранено" eval 'has "$R" "80/tcp mine"'

# ---------------- идемпотентность в обоих режимах ----------------
new_env; echo 'Port 22' >> "$SSHD_CONFIG"; echo '80/tcp mine' > "$STUB_DIR/ufw_rules"
SSH_CONNECTION="203.0.113.5 50000 198.51.100.1 2222" NET_FORCE_IPV6=1 mod firewall_apply 443 8443 >/dev/null
SSH_CONNECTION="203.0.113.5 50000 198.51.100.1 2222" NET_FORCE_IPV6=1 mod firewall_apply 443 8443 >/dev/null
check "firewall Dual-stack: повторный запуск идемпотентен (5 правил, без дублей)" \
  eval '[ "$(wc -l < "$STUB_DIR/ufw_rules")" = 5 ] && grep -qx IPV6=yes "$UFW_DEFAULTS_FILE"'

# ---------------- переключение режима: был yes → стал no ----------------
new_env; echo 'Port 22' >> "$SSHD_CONFIG"
SSH_CONNECTION="203.0.113.5 50000 198.51.100.1 2222" NET_FORCE_IPV6=1 mod firewall_apply 443 >/dev/null
grep -qx IPV6=yes "$UFW_DEFAULTS_FILE" || { bad "precondition: IPV6=yes"; exit 1; }
SSH_CONNECTION="203.0.113.5 50000 198.51.100.1 2222" NET_FORCE_IPV6=0 mod firewall_apply 443 >/dev/null
check "firewall: переключение yes→no при смене стека (сервер лишился IPv6)" \
  eval 'grep -qx IPV6=no "$UFW_DEFAULTS_FILE"'

# ---------------- SSH-порт всегда разрешён в обоих режимах ----------------
new_env; echo 'Port 22' >> "$SSHD_CONFIG"
OUT=$(SSH_CONNECTION="2001:db8::5 50000 2001:db8::1 2222" NET_FORCE_IPV6=1 mod firewall_apply 443); RC=$?
check "firewall Dual-stack: порт SSH-сессии 2222 разрешён (не теряем доступ по IPv6)" \
  eval '[ "$RC" = 0 ] && has "$(cat "$STUB_DIR/ufw_rules")" "2222/tcp ssh"'

# ---------------- неверный порт → die до изменений ----------------
new_env; echo 'Port 22' >> "$SSHD_CONFIG"
OUT=$(NET_FORCE_IPV6=1 mod firewall_apply 443 abc); RC=$?
check "firewall Dual-stack: неверный порт → die до любых изменений ufw" eval '[ "$RC" != 0 ] && ! inlog "ufw "'

# ---------------- итог ----------------
[ "$(sha256sum /etc/default/ufw 2>/dev/null)" = "$ETC_SUMS" ] \
  && ok "реальный /etc/default/ufw не изменён" || bad "реальный /etc/default/ufw изменён!"
echo; echo "Итого: PASS=$PASS FAIL=$FAIL"; for f in "${FAILED[@]}"; do echo "  - $f"; done
[ "$FAIL" = 0 ]
