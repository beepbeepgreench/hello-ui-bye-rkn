# Changelog

Все заметные изменения проекта `hello-ui-bye-rkn` документируются здесь.
Формат основан на [Keep a Changelog](https://keepachangelog.com/), версии — [SemVer](https://semver.org/).

## [v1.2.0] — 2026-12-03 (в разработке, ветка `feature/v1.2.0-hardening`)

### Безопасность — сетевая подсистема (dual-stack)
Это главный фокус релиза: установка теперь корректно работает на **IPv4-only**, **IPv6-only** и **Dual-stack** серверах.

- **`lib/ssh.sh` — IPv6-aware UFW.** `firewall_apply` больше не пишет безусловно `IPV6=no` в `/etc/default/ufw`. Добавлена функция `_net_have_ipv6()`: она проверяет наличие IPv6 (ядро + глобальный адрес или маршрут по умолчанию) и ставит `IPV6=yes` или `IPV6=no` соответственно. С `IPV6=yes` UFW автоматически создаёт правила `(v6)` для `ufw allow PORT/tcp` — оба стека защищены. Для тестов поддерживается env-переопределение `NET_FORCE_IPV6=0|1` (без заглушки `ip`). (N3, N6)
- `firewall_apply` теперь сообщает статус IPv6 в выводе (`IPv6: off` / `IPv6: on (UFW IPV6=yes)`).

### Тесты
- **`tests/network/run.sh`** — новый модульный тест dual-stack: `_net_have_ipv6` (IPv4-only/IPv6-only), `firewall_apply` ставит `IPV6=yes/no` по реальному стеку, идемпотентность в обоих режимах, переключение режима, порт SSH-сессии разрешён по IPv6. 12 проверок, все проходят.
- Существующие тесты `tests/ssh/run.sh` — без регрессий (6/6 firewall-тестов проходят).

### CI
- **`.github/workflows/tests.yml`** — GitHub Actions: проверка синтаксиса bash + Python, сборка `install.sh` через `build.sh`, запуск `tests/ssh/run.sh` и `tests/network/run.sh` на Ubuntu 22.04 и 24.04.

### Документация
- `CHANGELOG.md` — этот файл.
- `SECURITY.md` — политика безопасности и канал сообщения об уязвимостях.
- `docs/IPV6-DUALSTACK.md` — требования к сети и настройка IPv4/IPv6/dual-stack.

### Версии компонентов
- 3X-UI остался `v3.11.0` (проверено: **не уязвима** к [CVE-2026-55477](https://github.com/advisories/GHSA-jm48-m3rr-9hgg), патч в 3.3.1). Доступна v3.12.0 с security hardening — обновление отдельным релизом после тестов совместимости.

### Запланировано в рамках v1.2.0 (следующие коммиты в этом PR)
- `install.sh.in`: `detect_default_ifaces()` — универсальное определение интерфейса (IPv4+IPv6), `detect_public_ip` dual-stack, шаг 3 sysctl без жёсткого `ip -4`, `cmd_precheck` bind на `::`. (N1, N2, R3)
- `lib/domain.sh`: `domain_dns_check` принимает AAAA при наличии IPv6, `domain_write_nginx` добавляет `listen [::]:80`, `domain_disable`/`domain_setup` IPv6-aware. (N4, N5, R1, R2)
- `lib/ops.sh`: `ops_status` IPv6-блок — отчёт о стеке (IPv4-only/IPv6-only/Dual-stack), глобальные адреса, соответствие UFW `IPV6`. (N7)
- Пересборка `install.sh` через `build.sh`.
- Теги `v1.2.0` после merge (SELF_URL указывает на тег).

## [v1.1.0] — 2026-11-02
- Закреплён 3X-UI v3.11.0 с проверкой SHA-256.
- Режим «свой домен» (Reality steal-oneself): nginx + Let's Encrypt + сайт-заглушка (card/status/rates).
- `sni.py` — подбор/проверка сайта маскировки (TLS 1.3, h2, X25519, RDAP, CDN).
- SSH-харденинг с доказательством входа по ключу, fail2ban с защитой от самобана.
- Бэкапы: ежедневный cron, `sqlite3 .backup` + integrity_check, ротация 14.
- Обновление 3X-UI с точкой отката и автооткатом.
- Меню `vpn-setup` + CLI-команды, `precheck`, `check-server.sh`.
