#!/usr/bin/env bash
# Собирает install.sh из install.sh.in + lib/*.
#
# Обычная сборка:
#   bash build.sh
#
# Сборка из тестовой ветки:
#   VERSION=v1.2.0-test.1 \
#   REF=feature/v1.2.0-hardening \
#   UPDATE_REF=feature/v1.2.0-hardening \
#   bash build.sh

set -Eeuo pipefail
cd "$(dirname "$0")"

VERSION=${VERSION:-$(cat VERSION 2>/dev/null || echo v0.0.0-dev)}
REPO=${REPO:-beepbeepgreench/hello-ui-bye-rkn}

# REF определяет, откуда будет скачиваться первоначальный install.sh.
# UPDATE_REF определяет, откуда будет скачиваться версия для команды update.
REF=${REF:-$VERSION}
UPDATE_REF=${UPDATE_REF:-main}

SELF_URL=${SELF_URL:-https://raw.githubusercontent.com/${REPO}/${REF}/install.sh}
UPDATE_URL=${UPDATE_URL:-https://raw.githubusercontent.com/${REPO}/${UPDATE_REF}/install.sh}

for f in lib/provision.py lib/sni.py; do
  [ -f "$f" ] || { echo "нет $f"; exit 1; }
  if grep -q '^PYEOF$' "$f"; then
    echo "$f не должен содержать строку PYEOF"
    exit 1
  fi
done
[ -d "lib/sites" ] || { echo "ОШИБКА: нет директории lib/sites"; exit 1; }
# Шаблоны сайтов-масок — детерминированный tar.gz в base64.
SITES_B64=$(tar --sort=name --mtime='2026-01-01 00:00Z' --owner=0 --group=0 --numeric-owner \
  --exclude='__pycache__' --exclude='*.pyc' -C lib/sites -cf - . | gzip -9n | base64)

export SITES_B64 VERSION SELF_URL UPDATE_URL

if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
    echo "ОШИБКА: Python 3 не найден. Установи Python 3 и добавь его в PATH."
    exit 1
fi
PYTHON=$(command -v python3 || command -v python)

if [ -z "$PYTHON" ]; then
  echo "ОШИБКА: Python 3 не найден. Установи Python 3 и добавь его в PATH."
  exit 1
fi

"$PYTHON" - <<'PY'
import os
import re

s = open("install.sh.in", encoding="utf-8").read()

def lib_sh(m):
    path = f"lib/{m.group(1)}.sh"
    body = open(path, encoding="utf-8").read()
    if body.startswith("#!"):
        body = body.split("\n", 1)[1] if "\n" in body else ""
    return body.rstrip("\n")

# ИСПРАВЛЕНО: ([a-zA-Z0-9_.-]+) вместо (\w+) поддерживает дефисы и точки в именах файлов
s = re.sub(r"@@LIB_SH:([a-zA-Z0-9_.-]+)@@", lib_sh, s)

for marker, path in (
    ("@@PROVISION@@", "lib/provision.py"),
    ("@@SNI@@", "lib/sni.py"),
):
    assert s.count(marker) == 1, f"ожидался ровно один маркер {marker}, найдено: {s.count(marker)}"
    s = s.replace(marker, open(path, encoding="utf-8").read().rstrip("\n"))

assert s.count("@@SITES@@") == 1, f"ожидался ровно один маркер @@SITES@@, найдено: {s.count('@@SITES@@')}"
s = s.replace("@@SITES@@", os.environ["SITES_B64"])

for marker, env_name in (
    ("@@VERSION@@", "VERSION"),
    ("@@SELF_URL@@", "SELF_URL"),
    ("@@UPDATE_URL@@", "UPDATE_URL"),
):
    assert s.count(marker) >= 1, f"не найден маркер {marker}"
    s = s.replace(marker, os.environ[env_name])

# ИСПРАВЛЕНО: теперь выводит, что именно осталось, чтобы не гадать
import re
unmatched = re.findall(r"@@[^@]*@@", s)
assert not unmatched, f"остались незаменённые маркеры: {unmatched}"

with open("install.sh", "w", encoding="utf-8") as f:
    f.write(s)
PY

chmod 700 install.sh
bash -n install.sh

echo "install.sh собран"
echo "VERSION:    ${VERSION}"
echo "SELF_URL:   ${SELF_URL}"
echo "UPDATE_URL: ${UPDATE_URL}"
echo "Строк:      $(wc -l < install.sh)"
