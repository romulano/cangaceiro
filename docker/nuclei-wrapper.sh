#!/usr/bin/env bash
# Wrapper do cangaceiro para o nuclei (instalado como /usr/local/bin/nuclei.real).
#
# Por que existe: o nuclei IGNORA HTTP_PROXY/HTTPS_PROXY no tráfego de scan, mas
# RESPEITA a flag -proxy e é fail-closed (aborta se o proxy cair). Sem este wrapper,
# "nuclei -u alvo" sairia pelo IP real do operador, furando o proxy/escopo do cangaceiro.
# O wrapper injeta -proxy automaticamente, aponta o diretório de templates persistente
# e deixa o OOB/interactsh configurável — sem o LLM precisar lembrar de nada disso.
#
# Overrides por env:
#   CANGACEIRO_NUCLEI_OOB=off        desliga o interactsh (-ni), zero contato externo
#   CANGACEIRO_NUCLEI_OOB=<url>      usa um interactsh self-hosted (-iserver <url>)
#   (não definido)                  mantém o interactsh público padrão (oast.fun etc.)
# Flags que o usuário/LLM passar explicitamente sempre têm prioridade e não são duplicadas.

set -o pipefail

real=/usr/local/bin/nuclei.real
args=("$@")

# has <longo> <curto>: verdadeiro se algum argumento já é uma dessas flags
has() {
  local f
  for f in "${args[@]}"; do
    if [[ "$f" == "$1" || "$f" == "$2" ]]; then return 0; fi
  done
  return 1
}

extra=()

# 1) Proxy do cangaceiro: prende o tráfego de scan ao proxy (herda o fail-closed).
proxy="${HTTPS_PROXY:-${https_proxy:-${HTTP_PROXY:-$http_proxy}}}"
if [[ -n "$proxy" ]] && ! has -proxy -p; then
  extra+=(-proxy "$proxy")
fi

# 2) Templates persistentes no volume + sem auto-update (determinismo/offline).
has -update-template-dir -ud  || extra+=(-ud /app/data/nuclei-templates)
has -disable-update-check -duc || extra+=(-duc)

# 3) OOB / interactsh (padrão: público ligado).
case "${CANGACEIRO_NUCLEI_OOB:-}" in
  off|OFF|no|0|false)
    has -no-interactsh -ni || extra+=(-ni)
    ;;
  "")
    : # público padrão — nada a fazer
    ;;
  *)
    has -interactsh-server -iserver || extra+=(-iserver "$CANGACEIRO_NUCLEI_OOB")
    ;;
esac

exec "$real" "${extra[@]}" "${args[@]}"
