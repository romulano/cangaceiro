#!/usr/bin/env bash
set -u
cd "$(dirname "$0")"

mode="${1:-native}"
[ $# -gt 0 ] && shift

IGNORAR=" "

ferramentas() {
  if [ $# -gt 0 ]; then printf '%s\n' "$@"; return; fi
  for d in */; do
    d="${d%/}"
    [ -f "$d/main.go" ] || continue
    case "$IGNORAR" in *" $d "*) continue ;; esac
    echo "$d"
  done
}

fontes() {
  local t="$1"
  find "$t" \( -path "$t/dados" -o -path "$t/logs" -o -path "$t/motor-tmp" -o -path "$t/corpus" \
      -o -path "$t/testdata" -o -path "$t/evid" -o -path "$t/mocks" \) -prune -o -type f \
      \( -name '*.go' ! -name '*_test.go' -o -name go.mod -o -name go.sum \) -print
  local e
  for e in $(grep -h '^//go:embed' "$t"/*.go 2>/dev/null | cut -d' ' -f2-); do
    [ -e "$t/$e" ] && find "$t/$e" -type f
  done
}

estado() {
  local t="$1" bin="$1/$1" f
  [ -x "$bin" ] || { echo ausente; return; }
  while IFS= read -r f; do
    if [ "$f" -nt "$bin" ]; then echo desatualizado; return; fi
  done < <(fontes "$t")
  echo ok
}

compilar() {
  local t="$1" saida="$2"; shift 2
  ( cd "$t" && { [ -f go.mod ] || go mod init "$t" >/dev/null 2>&1; } &&
    GOFLAGS="${GOFLAGS:--buildvcs=false}" "$@" go build "${flags[@]}" -o "$saida" . )
}

flags=()
env_prefix=(env)
case "$mode" in
  static) env_prefix=(env CGO_ENABLED=0 GOOS=linux GOARCH=amd64); flags=(-ldflags='-s -w') ;;
  native|atualizar|lista|check|contrato) ;;
  *) echo "modo desconhecido: $mode (native | static | atualizar | lista | check | contrato)" >&2; exit 2 ;;
esac

excecao() {
  [ -f arsenal-excecoes.txt ] || return 1
  awk -v t="$1" -v i="$2" '$1==t && $2==i && NF>=3 {achou=1} END {exit !achou}' arsenal-excecoes.txt
}

if [ "$mode" != lista ] && [ "$mode" != contrato ] && ! command -v go >/dev/null 2>&1; then
  echo "go não está instalado aqui. Sem Go no host, use o container:" >&2
  echo "  docker run --rm --user \$(id -u):\$(id -g) -e HOME=/tmp -v \"\$PWD\":/p -w /p golang:1.22-bookworm ./build.sh $mode" >&2
  exit 2
fi

fail=0
n=0
compiladas=0
tmp=""
[ "$mode" = check ] && tmp="$(mktemp -d)" && trap 'rm -rf "$tmp"' EXIT

while IFS= read -r t; do
  [ -d "$t" ] || { echo "!! $t: pasta ausente"; fail=1; continue; }
  n=$((n + 1))
  case "$mode" in
    lista)
      printf '%-14s %s\n' "$(estado "$t")" "$t"
      ;;
    contrato)
      if [ ! -x "$t/$t" ]; then echo "SEM BINÁRIO  $t"; fail=1; continue; fi
      ajuda="$(cd /tmp && timeout 5 "$OLDPWD/$t/$t" -h 2>&1 </dev/null | head -c 20000)"
      if [ -z "$ajuda" ]; then echo "SEM -h      $t"; fail=1; continue; fi
      if ! printf '%s' "$ajuda" | grep -q -- '-json' && ! excecao "$t" json; then
        echo "SEM -json   $t (implemente o NDJSON ou justifique em arsenal-excecoes.txt)"; fail=1; continue
      fi
      echo "ok          $t"
      ;;
    check)
      if ! compilar "$t" "$tmp/$t" "${env_prefix[@]}" >"$tmp/$t.log" 2>&1; then
        echo "ERRO build  $t"; sed 's/^/   | /' "$tmp/$t.log" | head -8; fail=1; continue
      fi
      if ! (cd "$t" && go vet ./... >"$tmp/$t.vet" 2>&1); then
        echo "ERRO vet    $t"; sed 's/^/   | /' "$tmp/$t.vet" | head -8; fail=1; continue
      fi
      if ls "$t"/*_test.go >/dev/null 2>&1; then
        if ! (cd "$t" && go test -count=1 ./... >"$tmp/$t.test" 2>&1); then
          echo "ERRO test   $t"; grep -E '^(--- FAIL|FAIL|panic:)|_test\.go:[0-9]+' "$tmp/$t.test" | head -10 | sed 's/^/   | /'
          fail=1; continue
        fi
        echo "ok          $t"
      else
        echo "ok (sem teste) $t"
      fi
      ;;
    *)
      if [ "$mode" = atualizar ]; then
        st="$(estado "$t")"
        [ "$st" = ok ] && continue
        echo "→ $t ($st)"
      fi
      if compilar "$t" "$t" "${env_prefix[@]}"; then
        [ "$(id -u)" = 0 ] && chown --reference="$t" "$t/$t" 2>/dev/null
        compiladas=$((compiladas + 1))
        echo "ok  $t  ($(du -h "$t/$t" 2>/dev/null | cut -f1))"
      else
        echo "ERRO ao compilar $t"; fail=1
      fi
      ;;
  esac
done < <(ferramentas "$@")

case "$mode" in
  atualizar) echo "arsenal: $n ferramenta(s), $compiladas compilada(s) agora$([ $fail = 1 ] && echo ', COM FALHA')" ;;
  check|contrato) [ $fail = 0 ] && echo "$mode: $n ferramenta(s) ok" ;;
esac
exit $fail
