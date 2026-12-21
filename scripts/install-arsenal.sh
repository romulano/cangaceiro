#!/usr/bin/env bash
# install-arsenal.sh — instala no host os BINÁRIOS dos plugins HABILITADOS do Cangaceiro.
#
# O gerenciador de Plugins (aba Plugins / store/plugin_catalog.go) só dá CONSCIÊNCIA de
# catálogo + mostra o comando de instalação de cada ferramenta; ele NÃO instala binário.
# Este script fecha essa lacuna: baixa os executáveis prontos (releases oficiais) para
# ~/.local/bin — que já está no PATH do processo cangaceiro — para o agente conseguir
# REALMENTE invocá-los via bash.
#
# Projetado para este host: sem Go, sem cargo, sem pipx, sem sudo. Por isso usa binários
# pré-compilados (não `go install`), instaladores oficiais (trivy/grype/trufflehog) e um
# venv para o arjun. É idempotente (pula o que já existe) e NÃO aborta no primeiro erro:
# tenta tudo e imprime um resumo + tabela de verificação no final.
#
# Flags por variável de ambiente:
#   FORCE=1            reinstala mesmo se o binário já existir
#   NO_TEMPLATES=1     não roda `nuclei -update-templates`
#   WITH_KNOWLEDGE=1   também clona os repositórios de conhecimento (PayloadsAllTheThings,
#                      InternalAllTheThings, HackTricks) — são grandes; padrão: NÃO clona
#   GITHUB_TOKEN=...   usado nas chamadas à API do GitHub (evita rate limit de 60/h)
#   BIN=<dir>          diretório de binários (padrão ~/.local/bin)
#   LIB=<dir>          diretório de libs/repos (padrão ~/.local/share/arsenal)

set -uo pipefail

BIN="${BIN:-$HOME/.local/bin}"
LIB="${LIB:-$HOME/.local/share/arsenal}"
FORCE="${FORCE:-0}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$BIN" "$LIB"
export PATH="$BIN:$PATH"

OK=(); SKIP=(); FAIL=()
have(){ command -v "$1" >/dev/null 2>&1; }
log(){ printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
note(){ printf '    %s\n' "$*"; }

ghhdr=()
[ -n "${GITHUB_TOKEN:-}" ] && ghhdr=(-H "Authorization: Bearer $GITHUB_TOKEN")

# gh_asset <owner/repo> <regex> -> baixa o 1º asset da última release que casa; ecoa o caminho
gh_asset(){
  local url
  url=$(curl -fsSL "${ghhdr[@]}" "https://api.github.com/repos/$1/releases/latest" 2>/dev/null \
        | jq -r '.assets[].browser_download_url' 2>/dev/null \
        | grep -Ei "$2" \
        | grep -viE 'sha256|sha512|checksums|\.sig|\.pem|\.txt$|\.asc$|arm64|armv|aarch64|windows|darwin|\.deb$|\.rpm$|\.msi$|freebsd|openbsd|[_-]386' \
        | head -1)
  [ -n "$url" ] || return 1
  local out="$TMP/${url##*/}"
  curl -fsSL "$url" -o "$out" 2>/dev/null || return 1
  printf '%s' "$out"
}

# place <arquivo> <nome-dentro> <nome-final> -> extrai (zip/tar/plano) e instala em $BIN
place(){
  local f="$1" want="$2" final="$3" d="$TMP/x.$RANDOM"; mkdir -p "$d"
  case "$f" in
    *.zip)          unzip -oq "$f" -d "$d" 2>/dev/null ;;
    *.tar.gz|*.tgz) tar -xzf "$f" -C "$d" 2>/dev/null ;;
    *.tar.xz)       tar -xJf "$f" -C "$d" 2>/dev/null ;;
    *.gz)           gunzip -c "$f" > "$d/$want" 2>/dev/null ;;   # binário comprimido em .gz puro (ex.: x8)
    *)              cp "$f" "$d/$want" ;;
  esac
  local src
  src=$(find "$d" -type f -name "$want" | head -1)
  [ -n "$src" ] || src=$(find "$d" -type f -perm -u+x ! -iname '*.txt' ! -iname '*.md' ! -iname 'license*' | head -1)
  [ -n "$src" ] || return 1
  install -m 0755 "$src" "$BIN/$final"
}

# install_bin <final> <owner/repo> <asset_regex> [nome-dentro=final]
install_bin(){
  local name="$1" repo="$2" rx="$3" inner="${4:-$1}"
  if have "$name" && [ "$FORCE" != 1 ]; then SKIP+=("$name  ($(command -v "$name"))"); return; fi
  log "$name  <-  github.com/$repo"
  local f
  if ! f=$(gh_asset "$repo" "$rx"); then FAIL+=("$name (asset não encontrado p/ /$rx/)"); return; fi
  note "baixado: ${f##*/}"
  if place "$f" "$inner" "$name"; then OK+=("$name"); note "instalado: $BIN/$name"
  else FAIL+=("$name (falhou ao extrair '$inner')"); fi
}

# install_script <final> <comando> -> roda instalador oficial que grava em $BIN
install_script(){
  local name="$1"; shift
  if have "$name" && [ "$FORCE" != 1 ]; then SKIP+=("$name  ($(command -v "$name"))"); return; fi
  log "$name  (instalador oficial)"
  if bash -c "$*"; then
    if have "$name"; then OK+=("$name"); note "instalado: $(command -v "$name")"
    else FAIL+=("$name (instalador rodou, binário não apareceu)"); fi
  else FAIL+=("$name (instalador falhou)"); fi
}

echo "================================================================"
echo " Cangaceiro — install-arsenal (plugins habilitados -> $BIN)"
echo "================================================================"

# ---------- Recon / superfície — ProjectDiscovery (zip _linux_amd64, binário = nome) ----------
install_bin subfinder projectdiscovery/subfinder 'linux_amd64\.zip$'
install_bin httpx     projectdiscovery/httpx     'linux_amd64\.zip$'   # normalmente já instalado -> pulado
install_bin katana    projectdiscovery/katana    'linux_amd64\.zip$'
install_bin naabu     projectdiscovery/naabu     'linux_amd64\.zip$'
install_bin dnsx      projectdiscovery/dnsx      'linux_amd64\.zip$'
install_bin tlsx      projectdiscovery/tlsx      'linux_amd64\.zip$'
install_bin nuclei    projectdiscovery/nuclei    'linux_amd64\.zip$'

# ---------- Recon extra / AD / segredos / nuvem / SCA / API (releases) ----------
install_bin gowitness   sensepost/gowitness   'linux[-_]amd64'       gowitness
install_bin adalanche   lkarlslund/Adalanche  'adalanche-linux-x64'  adalanche
install_bin gitleaks    gitleaks/gitleaks     'linux_x64\.tar\.gz$'  gitleaks
install_bin cloudfox    BishopFox/cloudfox    'linux-amd64\.zip$'    cloudfox
install_bin osv-scanner google/osv-scanner    'linux_amd64$'         osv-scanner
install_bin kr          assetnote/kiterunner  'linux_amd64\.tar\.gz$' kr
install_bin x8          Sh1Yo/x8              'linux'                x8

# ---------- Instaladores oficiais (baixam binário pronto, sem Go) ----------
install_script trivy      "curl -sfL  https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b '$BIN'"
install_script grype      "curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh          | sh -s -- -b '$BIN'"
install_script trufflehog "curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b '$BIN'"

# ---------- Arjun (Python) via venv dedicado (host é PEP 668 / externally-managed) ----------
if have arjun && [ "$FORCE" != 1 ]; then SKIP+=("arjun  ($(command -v arjun))")
else
  log "arjun  (venv + pip)"
  if python3 -m venv "$LIB/arjun-venv" >/dev/null 2>&1 \
     && "$LIB/arjun-venv/bin/pip" -q install --upgrade pip arjun >/dev/null 2>&1 \
     && [ -x "$LIB/arjun-venv/bin/arjun" ]; then
    ln -sf "$LIB/arjun-venv/bin/arjun" "$BIN/arjun"; OK+=("arjun"); note "instalado: $BIN/arjun -> venv"
  else FAIL+=("arjun (venv/pip falhou)"); fi
fi

# ---------- ysoserial (jar Java) — coloca o jar + wrapper; precisa de java em runtime ----------
if have ysoserial && [ "$FORCE" != 1 ]; then SKIP+=("ysoserial  ($(command -v ysoserial))")
else
  log "ysoserial  (jar)"
  if f=$(gh_asset frohoff/ysoserial '\.jar$'); then
    cp "$f" "$LIB/ysoserial.jar"
    printf '#!/usr/bin/env bash\nexec java -jar "%s" "$@"\n' "$LIB/ysoserial.jar" > "$BIN/ysoserial"
    chmod +x "$BIN/ysoserial"
    if have java; then OK+=("ysoserial"); else OK+=("ysoserial (jar pronto — FALTA java)"); fi
    note "jar: $LIB/ysoserial.jar"
  else FAIL+=("ysoserial (jar não encontrado nas releases)"); fi
fi

# ---------- PHPGGC (script PHP) — clona + wrapper; precisa de php em runtime ----------
log "phpggc  (git clone)"
if [ -d "$LIB/phpggc/.git" ] && [ "$FORCE" != 1 ]; then git -C "$LIB/phpggc" pull -q 2>/dev/null || true
else rm -rf "$LIB/phpggc"; git clone -q --depth 1 https://github.com/ambionics/phpggc "$LIB/phpggc" 2>/dev/null || true; fi
if [ -f "$LIB/phpggc/phpggc" ]; then
  ln -sf "$LIB/phpggc/phpggc" "$BIN/phpggc"
  if have php; then OK+=("phpggc"); else OK+=("phpggc (pronto — FALTA php)"); fi
else FAIL+=("phpggc (clone falhou)"); fi

# ---------- nuclei-templates (precisa do nuclei) ----------
if have nuclei && [ "${NO_TEMPLATES:-0}" != 1 ]; then
  log "nuclei-templates  (nuclei -update-templates)"
  if nuclei -update-templates -silent >/dev/null 2>&1; then OK+=("nuclei-templates"); else FAIL+=("nuclei-templates (update falhou)"); fi
elif ! have nuclei; then
  FAIL+=("nuclei-templates (nuclei não instalado)")
fi

# ---------- Conhecimento (opt-in: WITH_KNOWLEDGE=1) ----------
if [ "${WITH_KNOWLEDGE:-0}" = 1 ]; then
  mkdir -p "$LIB/knowledge"
  while read -r n repo; do
    [ -z "$n" ] && continue
    log "conhecimento: $n  (git clone $repo)"
    d="$LIB/knowledge/$n"
    if [ -d "$d/.git" ]; then git -C "$d" pull -q 2>/dev/null && OK+=("kb:$n") || FAIL+=("kb:$n (pull)")
    else git clone -q --depth 1 "https://github.com/$repo" "$d" 2>/dev/null && OK+=("kb:$n") || FAIL+=("kb:$n (clone)"); fi
  done <<'KB'
payloadsallthethings swisskyrepo/PayloadsAllTheThings
internalallthethings swisskyrepo/InternalAllTheThings
hacktricks HackTricks-wiki/hacktricks
KB
else
  note ""
  note "repos de conhecimento NÃO clonados (rode com WITH_KNOWLEDGE=1 para incluir)."
fi

# ================================= RESUMO =================================
log "RESUMO"
printf '  \033[32mOK (%d)\033[0m:       %s\n' "${#OK[@]}"   "${OK[*]:-—}"
printf '  \033[33mJÁ TINHA (%d)\033[0m: %s\n' "${#SKIP[@]}" "${SKIP[*]:-—}"
printf '  \033[31mFALHOU (%d)\033[0m:   %s\n' "${#FAIL[@]}" "${FAIL[*]:-—}"

log "VERIFICAÇÃO (command -v)"
for b in subfinder httpx katana naabu dnsx tlsx nuclei gowitness adalanche \
         trufflehog gitleaks cloudfox trivy osv-scanner grype kr arjun x8 \
         ysoserial phpggc nmap; do
  if p=$(command -v "$b" 2>/dev/null); then printf '  \033[32m✔\033[0m %-12s %s\n' "$b" "$p"
  else printf '  \033[31m✗\033[0m %-12s (não instalado)\n' "$b"; fi
done

echo
note "Binários em: $BIN  (no PATH do cangaceiro)"
note "Libs/repos em: $LIB"
note "Runtime pendente p/ alguns: java (ysoserial), php (phpggc)."
note "naabu usa libpcap; se falhar em runtime, precisa do pacote libpcap no host."
echo "================================================================"
# código de saída: 0 se nada falhou, 1 caso contrário (não impede a instalação parcial)
[ "${#FAIL[@]}" -eq 0 ]
