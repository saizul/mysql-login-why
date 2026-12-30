#!/usr/bin/env bash
# usage: tests/server.sh IMAGE   (needs docker and python3)
# Makes accounts on a real server, collects real refusals and checks what the tool says about them.
set -euo pipefail
image=$1
name="login-why-$$"
client=mysql; [[ $image == mariadb* ]] && client=mariadb
tmp=$(mktemp -d)
trap 'docker rm -fv "$name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
docker run -d --name "$name" -m 900m -e MYSQL_ROOT_PASSWORD=first "$image" >/dev/null
sql() { docker exec -i "$name" "$client" -h 127.0.0.1 -uroot -pfirst "$@" 2>/dev/null; }
for _ in $(seq 90); do sql -e 'select 1' >/dev/null && break; sleep 1; done

sql <<'SQL'
CREATE USER 'any'@'%' IDENTIFIED BY 'p1';
CREATE USER 'far'@'10.9.8.7' IDENTIFIED BY 'p1';
CREATE USER 'shop'@'localhost' IDENTIFIED BY 'p1';
SQL

check() { # expected code, then client arguments
  local want=$1; shift
  sql -e 'SELECT user, host, plugin FROM mysql.user' > "$tmp/accounts"
  local said
  said=$(docker exec "$name" "$client" "$@" -e 'select 1' 2>&1) && { echo "login worked: $*"; exit 1; }
  local got
  got=$(printf '%s' "$said" | PYTHONPATH=src python3 -m mysql_login_why - --no-local --json --accounts "$tmp/accounts" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["findings"][0]["code"])')
  echo "$want  $got  <- $(printf '%s' "$said" | tail -1)"
  [[ $got == "$want" ]]
}
check wrong-password -ushop -pbad
check no-password -ushop
check wrong-password -uany -pbad
check no-account -ufar -pp1
check no-account -unobody -pp1
check no-right -ushop -pp1 mysql
sql -e "CREATE USER ''@'localhost'"
check anonymous -uany -pp1
echo "OK $image"
