package scope

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"
	"sync"
)

type Scope struct {
	mu            sync.RWMutex
	hosts         map[string]bool
	autoHosts     map[string]string
	autoLine      map[string]int
	autoSeq       int
	domains       []string
	cidrs         []*net.IPNet
	denied        map[string]bool
	deniedDomains []string
	deniedCIDRs   []*net.IPNet
	// deniedEndpoints: host:porta SEMPRE bloqueados (serviços do próprio
	// operador — LLM, proxy de gravação, Gaiola, painel). Protege por PORTA,
	// então sobrevive mesmo quando o loopback é liberado como alvo.
	deniedEndpoints map[string]bool
	// loopbackOK: quando true, loopback (127/8, ::1, 0.0.0.0, localhost) conta
	// como EM ESCOPO — exceto os deniedEndpoints. Opt-in por missão
	// (CANGACEIRO_ALLOW_LOOPBACK_ALVO), para casos tipo gateway Myrtille cujo
	// alvo RDP é o próprio localhost do alvo.
	loopbackOK bool
}

func Parse(entries []string) *Scope {
	s := &Scope{hosts: map[string]bool{}, autoHosts: map[string]string{}, autoLine: map[string]int{}, denied: map[string]bool{}, deniedEndpoints: map[string]bool{}}
	for _, e := range entries {
		add(s, e)
	}
	return s
}

func (s *Scope) Clone() *Scope {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := &Scope{
		hosts:     make(map[string]bool, len(s.hosts)),
		autoHosts: make(map[string]string, len(s.autoHosts)),
		autoLine:  make(map[string]int, len(s.autoLine)),
		autoSeq:   s.autoSeq,
		denied:    make(map[string]bool, len(s.denied)),

		deniedEndpoints: make(map[string]bool, len(s.deniedEndpoints)),
		loopbackOK:      s.loopbackOK,
	}
	for k, v := range s.deniedEndpoints {
		cp.deniedEndpoints[k] = v
	}
	for k, v := range s.hosts {
		cp.hosts[k] = v
	}
	for k, v := range s.autoHosts {
		cp.autoHosts[k] = v
	}
	for k, v := range s.autoLine {
		cp.autoLine[k] = v
	}
	for k, v := range s.denied {
		cp.denied[k] = v
	}
	cp.domains = append([]string(nil), s.domains...)
	cp.cidrs = append([]*net.IPNet(nil), s.cidrs...)
	cp.deniedDomains = append([]string(nil), s.deniedDomains...)
	cp.deniedCIDRs = append([]*net.IPNet(nil), s.deniedCIDRs...)
	return cp
}

func (s *Scope) Exclude(entry string) string {
	entry = strings.TrimSpace(strings.ToLower(entry))
	if entry == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.Contains(entry, "/") {
		if _, ipnet, err := net.ParseCIDR(entry); err == nil {
			s.deniedCIDRs = append(s.deniedCIDRs, ipnet)
			return entry
		}
	}
	if net.ParseIP(entry) != nil {
		s.denied[entry] = true
		return entry
	}
	d := strings.TrimPrefix(entry, "*.")
	s.deniedDomains = append(s.deniedDomains, d)
	return d
}

func (s *Scope) excludedLocked(host string) bool {
	if s.denied[host] {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range s.deniedCIDRs {
			if c.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range s.deniedDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func add(s *Scope, e string) {
	e = strings.TrimSpace(strings.ToLower(e))
	if e == "" {
		return
	}
	if strings.Contains(e, "/") {
		if _, ipnet, err := net.ParseCIDR(e); err == nil {
			s.cidrs = append(s.cidrs, ipnet)
			return
		}
	}
	if ip := net.ParseIP(e); ip != nil {
		s.hosts[e] = true
		return
	}
	e = strings.TrimPrefix(e, "*.")
	s.domains = append(s.domains, e)
}

func (s *Scope) Add(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	add(s, entry)
	return strings.ToLower(entry)
}

var reVhostName = regexp.MustCompile(`^(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)

var reservadoVhost = map[string]bool{
	"localhost": true, "localhost.localdomain": true,
	"ip6-localhost": true, "ip6-loopback": true, "broadcasthost": true,
}

func ValidVhostName(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil || reservadoVhost[h] {
		return false
	}
	return reVhostName.MatchString(h)
}

func (s *Scope) AddExactHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || strings.ContainsAny(h, "/ \t\r\n:") || net.ParseIP(h) != nil ||
		!strings.ContainsAny(h, "abcdefghijklmnopqrstuvwxyz") {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[h] = true
	return h
}

func validVhostLabel(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || strings.ContainsAny(n, "/ \t\r\n:") || net.ParseIP(n) != nil ||
		!strings.ContainsAny(n, "abcdefghijklmnopqrstuvwxyz") {
		return ""
	}
	return n
}

func canonIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if p := net.ParseIP(ip); p != nil {
		return p.String()
	}
	return strings.ToLower(ip)
}

func (s *Scope) AddAutoVhost(name, ip string) string {
	if added := s.AddAutoVhostLine(ip, []string{name}); len(added) == 1 {
		return added[0]
	}
	return ""
}

func (s *Scope) AddAutoVhostLine(ip string, names []string) []string {
	cip := canonIP(ip)
	var clean []string
	for _, name := range names {
		if n := validVhostLabel(name); n != "" {
			clean = append(clean, n)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoHosts == nil {
		s.autoHosts = map[string]string{}
	}
	if s.autoLine == nil {
		s.autoLine = map[string]int{}
	}
	touched := map[int]bool{}
	for _, n := range clean {
		if lg, ok := s.autoLine[n]; ok {
			touched[lg] = true
		}
	}
	if len(touched) > 0 {
		for name, lg := range s.autoLine {
			if touched[lg] {
				delete(s.autoLine, name)
				delete(s.autoHosts, name)
				delete(s.hosts, name)
			}
		}
	}
	s.autoSeq++
	lg := s.autoSeq
	for _, n := range clean {
		s.hosts[n] = true
		s.autoHosts[n] = cip
		s.autoLine[n] = lg
	}
	return clean
}

func (s *Scope) IsAutoHostAt(h, ip string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return false
	}
	cip := canonIP(ip)
	s.mu.RLock()
	defer s.mu.RUnlock()
	pinned, ok := s.autoHosts[h]
	return ok && pinned == cip
}

func (s *Scope) IsAutoHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.autoHosts[h]
	return ok
}

func (s *Scope) RemoveAutoHostLine(h string) []string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lg, ok := s.autoLine[h]
	if !ok {
		if _, isAuto := s.autoHosts[h]; isAuto {
			delete(s.autoHosts, h)
			delete(s.hosts, h)
			return []string{h}
		}
		return nil
	}
	var removed []string
	for name, g := range s.autoLine {
		if g == lg {
			delete(s.autoLine, name)
			delete(s.autoHosts, name)
			delete(s.hosts, name)
			removed = append(removed, name)
		}
	}
	return removed
}

func (s *Scope) RemoveAutoHost(h string) bool {
	return len(s.RemoveAutoHostLine(h)) > 0
}

func (s *Scope) RemoveAutoHostsForIP(ip string) []string {
	cip := canonIP(ip)
	if cip == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed []string
	for name, pinned := range s.autoHosts {
		if pinned == cip {
			delete(s.autoHosts, name)
			delete(s.autoLine, name)
			delete(s.hosts, name)
			removed = append(removed, name)
		}
	}
	return removed
}

func (s *Scope) Deny(hosts ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			s.denied[h] = true
		}
	}
}

func (s *Scope) activeLocked() bool {
	return len(s.hosts) > 0 || len(s.domains) > 0 || len(s.cidrs) > 0
}

func (s *Scope) Active() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeLocked()
}

func (s *Scope) InScope(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.excludedLocked(host) {
		return false
	}
	if !s.activeLocked() {
		return true
	}
	// Opt-in da missão: loopback como alvo. A proteção dos serviços do operador
	// NÃO depende disto — é por host:porta (deniedEndpoints), imposta no guard.
	if s.loopbackOK && IsLoopbackHost(host) {
		return true
	}
	if s.hosts[host] {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range s.cidrs {
			if c.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range s.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

var (
	reURL  = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	reIPv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	reHost = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b`)
)

var fileExts = map[string]bool{
	"php": true, "phtml": true, "phar": true, "txt": true, "html": true, "htm": true,
	"js": true, "css": true, "json": true, "xml": true, "yaml": true, "yml": true,
	"py": true, "rb": true, "pl": true, "sh": true, "bash": true, "go": true, "c": true,
	"jsp": true, "asp": true, "aspx": true, "jar": true, "war": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "webp": true,
	"log": true, "conf": true, "cfg": true, "ini": true, "env": true, "bak": true, "old": true, "swp": true,
	"zip": true, "tar": true, "gz": true, "tgz": true, "bz2": true, "xz": true, "rar": true, "7z": true,
	"sql": true, "db": true, "sqlite": true, "md": true, "csv": true, "tsv": true, "pdf": true,
	"pem": true, "key": true, "crt": true, "cer": true, "pfx": true, "p12": true, "pub": true,
	"dtd": true, "xsd": true, "tpl": true, "twig": true, "ejs": true, "ts": true, "map": true,
	"bin": true, "dat": true, "raw": true, "out": true, "head": true, "hdr": true,
	"tmp": true, "temp": true, "b64": true, "hex": true, "resp": true, "body": true,
	"dump": true, "har": true, "pcap": true, "headers": true, "cookies": true,
	"cookie": true, "der": true, "p7b": true, "lst": true, "part": true, "text": true,
}

func isFileName(h string) bool {
	i := strings.LastIndex(h, ".")
	if i < 0 || i == len(h)-1 {
		return false
	}
	return fileExts[h[i+1:]]
}

var realTLDexts = map[string]bool{
	"sh": true, "zip": true, "md": true, "pl": true, "py": true, "pub": true,
}

func isRealTLDExt(h string) bool {
	i := strings.LastIndex(h, ".")
	if i < 0 || i == len(h)-1 {
		return false
	}
	return realTLDexts[h[i+1:]]
}

var networkCmds = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
	"telnet": true, "ssh": true, "scp": true, "sftp": true, "ftp": true, "lftp": true,
	"tftp": true, "rsync": true, "openssl": true, "nmap": true, "masscan": true, "zmap": true,
	"ping": true, "ping6": true, "fping": true, "hping3": true, "traceroute": true,
	"tracepath": true, "mtr": true, "dig": true, "host": true, "nslookup": true, "whois": true,
	"nikto": true, "gobuster": true, "dirb": true, "dirsearch": true, "feroxbuster": true,
	"ffuf": true, "wfuzz": true, "hydra": true, "medusa": true, "patator": true, "sqlmap": true,
	"wpscan": true, "whatweb": true, "httpie": true, "http": true, "https": true, "xh": true,
	"ab": true, "siege": true, "wrk": true, "smbclient": true, "rpcclient": true, "smbmap": true,
	"crackmapexec": true, "cme": true, "netexec": true, "nxc": true, "evil-winrm": true,
	"enum4linux": true, "snmpwalk": true, "snmpget": true, "onesixtyone": true, "showmount": true,
	"redis-cli": true, "mysql": true, "psql": true, "mongo": true, "mongosh": true, "ldapsearch": true,
}

var cmdPrefixSkip = map[string]bool{
	"sudo": true, "doas": true, "env": true, "time": true, "timeout": true,
	"stdbuf": true, "nohup": true, "setsid": true, "nice": true, "ionice": true,
	"proxychains": true, "proxychains4": true, "command": true, "builtin": true, "exec": true,
}

func isCmdStart(b byte) bool {
	return b == ';' || b == '|' || b == '&' || b == '(' || b == ')' || b == '\n' || b == '\r' || b == '`'
}

func inNetworkCmd(text string, start int) bool {
	i := start
	for i > 0 && !isCmdStart(text[i-1]) {
		i--
	}
	nextWord := func(from int) (string, int) {
		for from < start && (text[from] == ' ' || text[from] == '\t') {
			from++
		}
		s := from
		for from < start && text[from] != ' ' && text[from] != '\t' {
			from++
		}
		w := strings.ToLower(text[s:from])
		if !strings.ContainsRune(w, '=') {
			if k := strings.LastIndexByte(w, '/'); k >= 0 {
				w = w[k+1:]
			}
		}
		return w, from
	}
	verb, pos := nextWord(i)
	for verb != "" {
		if !cmdPrefixSkip[verb] && !strings.ContainsRune(verb, '=') {
			break
		}
		verb, pos = nextWord(pos)
		for verb != "" && (verb[0] == '-' || (verb[0] >= '0' && verb[0] <= '9')) {
			verb, pos = nextWord(pos)
		}
	}
	return networkCmds[verb]
}

func precededByFileArg(text string, start int) bool {
	i := start
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	if i == 0 {
		return false
	}
	if text[i-1] == '>' {
		return true
	}
	j := i
	for j > 0 && !isCmdSep(text[j-1]) {
		j--
	}
	switch text[j:i] {
	case "-o", "-D", "-T", "-b", "-c", "-O",
		"-oN", "-oG", "-oA", "-oX", "-oS",
		"--output", "--dump-header", "--cookie", "--cookie-jar",
		"--trace", "--trace-ascii":
		return true
	}
	return false
}

func isCmdSep(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == ';' || b == '|' || b == '&' || b == '(' || b == '='
}

const hostTrimCut = ".,;:!?)(][}{<>|&'\"`\\=*"

// urlPathSpans devolve os trechos [início,fim) que cobrem path/query/fragment
// de cada URL casada por reURL — ou seja, tudo DEPOIS da autoridade. O host de
// conexão de uma URL é a autoridade (já extraída pela reURL); nada no
// path/query/fragment é destino, então um token com cara de domínio ali (ex.:
// ?email=foo@maildrop.cc, ?next=outro.com) é dado, não alvo.
func urlPathSpans(text string) [][2]int {
	var spans [][2]int
	for _, loc := range reURL.FindAllStringIndex(text, -1) {
		u := text[loc[0]:loc[1]]
		si := strings.Index(u, "://")
		if si < 0 {
			continue
		}
		base := loc[0] + si + 3
		if j := strings.IndexAny(u[si+3:], "/?#"); j >= 0 {
			spans = append(spans, [2]int{base + j, loc[1]})
		}
	}
	return spans
}

func inSpans(spans [][2]int, pos int) bool {
	for _, s := range spans {
		if pos >= s[0] && pos < s[1] {
			return true
		}
	}
	return false
}

func Extract(text string) []string {
	seen := map[string]bool{}
	var out []string
	keep := func(h string) {
		h = strings.ToLower(strings.Trim(h, hostTrimCut))
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	pathSpans := urlPathSpans(text)
	for _, u := range reURL.FindAllString(text, -1) {
		host := hostFromURL(u)
		if host == "" {
			continue
		}
		if strings.ContainsAny(host, "$`{") {
			raw := hostFromURLRaw(u)
			if hosts, ok := expandHostVars(raw, text); ok {
				for _, h := range hosts {
					keep(h)
				}
				continue
			}
			host = resolveHostVar(raw, text)
		}
		keep(host)
	}
	for _, ip := range reIPv4.FindAllString(text, -1) {
		keep(ip)
	}
	for _, loc := range reHost.FindAllStringIndex(text, -1) {
		h := text[loc[0]:loc[1]]
		hl := strings.ToLower(strings.Trim(h, ".,"))
		if precededByFileArg(text, loc[0]) {
			continue
		}
		if loc[0] > 0 && text[loc[0]-1] == '/' {
			continue
		}
		// Dentro do path/query/fragment de uma URL: o host de conexão é a
		// autoridade (já extraída pela reURL). O que vem depois é dado — um
		// domínio ali (?email=foo@maildrop.cc) não é alvo.
		if inSpans(pathSpans, loc[0]) {
			continue
		}
		if inNetworkCmd(text, loc[0]) {
			if isFileName(hl) && !isRealTLDExt(hl) {
				continue
			}
			keep(h)
			continue
		}
		// Fora de comando de rede, um domínio precedido de '@' pode ser a
		// parte-domínio de um email usado como DADO (ex.: E='x@maildrop.cc') OU o
		// host de uma string de conexão com userinfo (ex.: impacket-secretsdump
		// CORP/admin:pass@dc.corp.local, cujo verbo não está em networkCmds).
		// Descartar só o primeiro: atHostIsData distingue pelos dois casos.
		if loc[0] > 0 && text[loc[0]-1] == '@' && atHostIsData(text, loc[0]-1) {
			continue
		}
		if isFileName(hl) {
			continue
		}
		// Fora de URL e de comando de rede, descartar o que é claramente CÓDIGO
		// e não host: chamada de método (subprocess.run(), literal de tecnologia
		// (ASP.NET) e identificador de dois rótulos com TLD "de palavra"
		// (metadata.name, subprocess.run). Um host real desses sufixos chega
		// pela URL ou pelo comando de rede, que têm ramos próprios acima — este
		// ramo genérico só empurrava o agente a disfarçar o comando.
		if codeNotHost(text, loc[1], hl) {
			continue
		}
		if !plausibleHostTLD(hl) {
			continue
		}
		keep(h)
	}
	return out
}

// techNotHost: literais de tecnologia que casam o formato de host mas nunca são
// um. Mantido mínimo para não descartar hosts .net reais (example.net).
var techNotHost = map[string]bool{
	"asp.net": true, "vb.net": true, "ado.net": true,
}

// wordyGTLD: gTLDs que também são identificadores comuns de código. Um token de
// dois rótulos com esse sufixo, fora de URL/comando de rede, é quase sempre
// código. Fora daqui ficam os sufixos internos (corp, lab, internal, htb…), que
// num pentest são mais provavelmente host de verdade.
var wordyGTLD = map[string]bool{
	"run": true, "name": true, "app": true, "dev": true, "live": true,
	"site": true, "store": true, "blog": true, "tech": true, "space": true,
	"pro": true, "mobi": true, "info": true, "online": true, "cloud": true,
	"biz": true, "xyz": true,
}

func codeNotHost(text string, end int, hl string) bool {
	if end < len(text) && text[end] == '(' { // subprocess.run(
		return true
	}
	if techNotHost[hl] {
		return true
	}
	if strings.Count(hl, ".") == 1 {
		if i := strings.LastIndex(hl, "."); i >= 0 && wordyGTLD[hl[i+1:]] {
			return true
		}
	}
	return false
}

// atHostIsData decide se o '@' em atIdx separa DADO (parte-domínio de um email,
// ex.: E='x@maildrop.cc' ou um bare foo@maildrop.cc) de um HOST de conexão
// (userinfo user:pass@host, CORP/admin:pass@host). Varre do '@' para trás até a
// fronteira do token shell (aspas são transparentes). Regra: um '=' antes da
// fronteira ⇒ lado direito de atribuição/parâmetro ⇒ dado; um userinfo com ':'
// ou '/' ⇒ credencial de conexão ⇒ host; um token "simples" (sem ':' nem '/')
// ⇒ email ⇒ dado.
func atHostIsData(text string, atIdx int) bool {
	hasCred := false
	for i := atIdx - 1; i >= 0; i-- {
		switch text[i] {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '`', '<', '>', ',':
			return !hasCred
		case '=':
			return true
		case ':', '/':
			hasCred = true
		}
	}
	return !hasCred
}

func hostFromURL(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(u), "http://"), "https://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	// Remove userinfo (user:pass@) antes de separar host:porta — senão
	// https://admin:pass@inscope.com/ viraria o pseudo-host "admin" (falso
	// positivo que bloquearia um host EM escopo).
	if at := strings.LastIndex(u, "@"); at >= 0 {
		u = u[at+1:]
	}
	if h, _, err := net.SplitHostPort(u); err == nil {
		return h
	}
	return u
}

func hostFromURLRaw(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	if at := strings.LastIndex(u, "@"); at >= 0 {
		u = u[at+1:]
	}
	if h, _, err := net.SplitHostPort(u); err == nil {
		return h
	}
	return u
}

var payloadFlagVal = regexp.MustCompile(`(?i)(^|[\s;|&(])(?:-d|--data(?:-raw|-binary|-ascii|-urlencode)?|--json|-F|--form|-H|--header|-A|--user-agent|-b|--cookie|-e|--referer|-u|--user)(?:=|\s+)('[^']*'|"(?:\\.|[^"\\])*"|[^\s;|&]+)`)

func stripPayloadValues(cmd string) string {
	return payloadFlagVal.ReplaceAllString(cmd, "$1 ")
}

// nonTargetFlagVal casa flags de programas do arsenal cujo VALOR é um
// banner/versão/produto/assinatura/hash/CPE — NUNCA um host de conexão. Sem
// isto, uma versão em quad pontilhado (ex.: "2.9.2.0", passada a cvecheck por
// -banner/-version) casa reIPv4 e é barrada como "fora do escopo". Dropar só o
// valor da flag preserva alvos reais passados em OUTRAS flags do mesmo comando
// (ex.: portscan -alvo 10.0.0.5 -version 2.0 continua extraindo 10.0.0.5).
var nonTargetFlagVal = regexp.MustCompile(`(?i)(^|[\s;|&(])--?(?:banner|version|ver|product|prod|fingerprint|fp|signature|sig|cpe|hash)(?:=|\s+)('[^']*'|"(?:\\.|[^"\\])*"|[^\s;|&]+)`)

func stripNonTargetFlags(cmd string) string {
	return nonTargetFlagVal.ReplaceAllString(cmd, "$1 ")
}

// IsLoopbackHost diz se o host é loopback/unspecified (127/8, ::1, 0.0.0.0) ou
// um nome reservado de loopback.
func IsLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	switch host {
	case "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback":
		return true
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// AllowLoopback liga/desliga o opt-in de loopback-como-alvo desta missão.
func (s *Scope) AllowLoopback(v bool) { s.mu.Lock(); s.loopbackOK = v; s.mu.Unlock() }

// LoopbackAllowed informa o estado do opt-in.
func (s *Scope) LoopbackAllowed() bool { s.mu.RLock(); defer s.mu.RUnlock(); return s.loopbackOK }

// normEndpoint normaliza "host:porta" (tira esquema/caminho, colapsa qualquer
// loopback para 127.0.0.1) para casar deniedEndpoints de forma estável.
func normEndpoint(ep string) string {
	ep = strings.ToLower(strings.TrimSpace(ep))
	ep = strings.TrimPrefix(strings.TrimPrefix(ep, "http://"), "https://")
	if i := strings.IndexAny(ep, "/?#"); i >= 0 {
		ep = ep[:i]
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil || port == "" {
		return ""
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || host == "localhost.localdomain" || host == "ip6-localhost" || host == "ip6-loopback" {
		host = "127.0.0.1"
	} else if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return host + ":" + port
}

// DenyEndpoint marca host:porta como SEMPRE bloqueado (serviços do operador).
func (s *Scope) DenyEndpoint(eps ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deniedEndpoints == nil {
		s.deniedEndpoints = map[string]bool{}
	}
	for _, e := range eps {
		if n := normEndpoint(e); n != "" {
			s.deniedEndpoints[n] = true
		}
	}
}

// EndpointDenied diz se host:porta bate num endpoint protegido do operador.
func (s *Scope) EndpointDenied(hostport string) bool {
	n := normEndpoint(hostport)
	if n == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.deniedEndpoints[n]
}

var reEndpoint = regexp.MustCompile(`(?i)(?:https?://)?(?:\[([0-9a-f:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})|([a-z0-9][a-z0-9.-]*)):(\d{1,5})`)

// ConnectEndpoints varre o preview CRU e devolve os host:porta citados
// (normalizados). Usado pelo guard só para barrar endpoints protegidos do
// operador — por isso varre tudo (inclusive corpo/headers), sem tirar payload.
func ConnectEndpoints(preview string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range reEndpoint.FindAllStringSubmatch(preview, -1) {
		host := m[1]
		if host == "" {
			host = m[2]
		}
		if host == "" {
			host = m[3]
		}
		port := m[4]
		if host == "" || port == "" {
			continue
		}
		ep := normEndpoint(host + ":" + port)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

var reForList = regexp.MustCompile(`(?s)\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.*?)(?:;|\n)\s*do\b`)

func dropDataOnlyForLists(s string) string {
	return reForList.ReplaceAllStringFunc(s, func(m string) string {
		sub := reForList.FindStringSubmatch(m)
		name := sub[1]
		rest := strings.Replace(s, m, " ", 1)
		if regexp.MustCompile(`\$\{?` + regexp.QuoteMeta(name) + `([^A-Za-z0-9_]|$)`).MatchString(rest) {
			return m
		}
		return "for " + name + " in _ ; do"
	})
}

func ConnectTargets(tool, preview string) []string {
	switch tool {
	case "http_request":
		var a struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(preview), &a) == nil {
			if strings.TrimSpace(a.URL) == "" {
				return nil
			}
			return Extract(a.URL)
		}
		return Extract(preview)
	default:
		cmd := preview
		var a struct {
			Command string `json:"command"`
			Input   string `json:"input"`
			Args    string `json:"args"`
		}
		if json.Unmarshal([]byte(preview), &a) == nil {
			switch {
			case strings.TrimSpace(a.Command) != "":
				cmd = a.Command
			case strings.TrimSpace(a.Input) != "":
				cmd = a.Input
			case strings.TrimSpace(a.Args) != "":
				cmd = a.Args
			}
		}
		return Extract(dropDataOnlyForLists(stripNonTargetFlags(stripPayloadValues(cmd))))
	}
}

func (s *Scope) ClassifyTargets(tool, preview string) (in, out []string) {
	for _, h := range ConnectTargets(tool, preview) {
		if s.InScope(h) {
			in = append(in, h)
		} else {
			out = append(out, h)
		}
	}
	return in, out
}

var gTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "mil": true,
	"int": true, "info": true, "biz": true, "name": true, "pro": true, "mobi": true,
	"xyz": true, "dev": true, "app": true, "cloud": true, "online": true, "site": true,
	"tech": true, "store": true, "blog": true, "live": true, "run": true, "space": true,
	"hc": true, "lab": true, "internal": true, "local": true, "localdomain": true,
	"lan": true, "corp": true, "intranet": true, "test": true, "htb": true,
}

func plausibleHostTLD(host string) bool {
	i := strings.LastIndex(host, ".")
	if i < 0 || i == len(host)-1 {
		return false
	}
	tld := host[i+1:]
	for k := 0; k < len(tld); k++ {
		if c := tld[k]; c < 'a' || c > 'z' {
			return false
		}
	}
	if len(tld) == 2 {
		return true
	}
	return gTLDs[tld]
}

var reHostVar = regexp.MustCompile(`\$\{?[A-Za-z_][A-Za-z0-9_]*\}?`)

func resolveHostVar(host, cmd string) string {
	m := reHostVar.FindStringIndex(host)
	if m == nil {
		return host
	}
	prefix := host[:m[0]]
	if prefix == "" || strings.ContainsAny(prefix, "$`") {
		return host
	}
	name := strings.Trim(host[m[0]:m[1]], "${}")
	vals := shellVarValues(cmd, name)
	if len(vals) == 0 {
		return host
	}
	for _, v := range vals {
		if v == "" {
			continue
		}
		switch v[0] {
		case '/', '?', '#', ':':
		default:
			return host
		}
	}
	return prefix
}

func hostOnly(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "https://")
	if i := strings.IndexAny(s, "/?#:"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, hostTrimCut)
}

func expandHostVars(host, cmd string) ([]string, bool) {
	if strings.Contains(host, "$(") || strings.ContainsRune(host, '`') {
		return nil, false
	}
	forms := []string{host}
	for pass := 0; pass < 8; pass++ {
		done := true
		var next []string
		for _, f := range forms {
			loc := reHostVar.FindStringIndex(f)
			if loc == nil {
				next = append(next, f)
				continue
			}
			done = false
			name := strings.Trim(f[loc[0]:loc[1]], "${}")
			vals := shellVarValues(cmd, name)
			if len(vals) == 0 {
				return nil, false
			}
			for _, v := range vals {
				next = append(next, f[:loc[0]]+v+f[loc[1]:])
				if len(next) > 64 {
					return nil, false
				}
			}
		}
		forms = next
		if done {
			break
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range forms {
		if reHostVar.MatchString(f) {
			return nil, false
		}
		if i := strings.IndexByte(f, '$'); i >= 0 {
			f = f[:i]
		}
		if h := hostOnly(f); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, true
}

func shellVarValues(cmd, name string) []string {
	var vals []string
	reFor := regexp.MustCompile(`(?s)\bfor\s+` + regexp.QuoteMeta(name) + `\s+in\s+(.*?)(?:;|\n)\s*do\b`)
	for _, mm := range reFor.FindAllStringSubmatch(cmd, -1) {
		for _, tok := range strings.Fields(mm[1]) {
			vals = append(vals, strings.Trim(tok, `'"`))
		}
	}
	reAssign := regexp.MustCompile(`(?m)(?:^|[\s;&|(])` + regexp.QuoteMeta(name) + `=('[^']*'|"[^"]*"|[^\s;&|)]*)`)
	for _, mm := range reAssign.FindAllStringSubmatch(cmd, -1) {
		vals = append(vals, strings.Trim(mm[1], `'"`))
	}
	return vals
}

func (s *Scope) Classify(text string) (in, out []string) {
	for _, h := range Extract(text) {
		if s.InScope(h) {
			in = append(in, h)
		} else {
			out = append(out, h)
		}
	}
	return in, out
}
