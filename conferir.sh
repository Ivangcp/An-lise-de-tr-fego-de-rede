#!/usr/bin/env bash
# Compara as saídas do laboratório com os valores esperados. Uso: ./conferir.sh [pasta de logs]
L=${1:-logs}; falhas=0
ok() { # descrição, esperado, encontrado
  if [ "$2" = "$3" ]; then s=OK; else s=DIFERENTE; falhas=$((falhas+1)); fi
  printf '%-10s %-38s esperado %-4s encontrado %s\n' "$s" "$1" "$2" "$3"
}
linhas() { if [ -f "$1" ]; then grep -c . "$1"; else echo 0; fi; }
eve() { if [ -f "$1" ]; then jq -r "select($2)|1" "$1" | grep -c .; else echo 0; fi; }
while read -r p conn http dns alertas; do
  ok "zeek $p conn.log" "$conn" "$(linhas "$L/zeek/$p/conn.log")"
  ok "zeek $p http.log" "$http" "$(linhas "$L/zeek/$p/http.log")"
  ok "zeek $p dns.log" "$dns" "$(linhas "$L/zeek/$p/dns.log")"
  ok "suricata $p flow" "$conn" "$(eve "$L/suricata/$p/eve.json" '.event_type=="flow"')"
  ok "suricata $p http" "$http" "$(eve "$L/suricata/$p/eve.json" '.event_type=="http"')"
  ok "suricata $p alert" "$alertas" "$(eve "$L/suricata/$p/eve.json" '.event_type=="alert"')"
done <<'T'
01-entrega 8 4 4 1
02-c2 25 22 3 20
03-varredura 50 0 0 1
04-exfiltracao 6 2 3 0
T
[ "$falhas" = 0 ] && echo "Tudo certo." || { echo "$falhas item(ns) diferente(s)."; exit 1; }
