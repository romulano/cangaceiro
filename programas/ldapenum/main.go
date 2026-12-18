package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.0"

type options struct {
	host     string
	port     int
	tls      bool
	gc       bool
	baseDN   string
	bindDN   string
	user     string
	domain   string
	password string
	ntHash   string
	scope    string
	filter   string
	attrs    []string
	pageSize int
	timeout  time.Duration
	preset   string
	outFile  string
	quiet    bool
	jsonOut  bool
}

func usage() {
	fmt.Fprintf(os.Stderr, `ldapenum %s — cliente LDAP para AD (anônimo, simples e NTLM pass-the-hash)

USO
  ldapenum -s <ip> [-b <baseDN>] [-f <filtro>] [atributos...] [auth] [opções]

CONEXÃO
  -s, -host <ip>     servidor LDAP (DC)
  -p, -port <n>      porta (padrão: 389; 636 com -tls; 3268/3269 com -gc)
  -tls               LDAPS (636)
  -gc                Global Catalog (3268, ou 3269 com -tls)
  -timeout <s>       timeout por operação                        (padrão: 10)

AUTENTICAÇÃO (sem nenhuma → bind anônimo)
  -D <bindDN>        bind simples com DN completo
  -u <usuario>       usuário (para bind simples user@dominio ou NTLM)
  -d, -domain <dom>  domínio (NetBIOS/FQDN) para o bind NTLM
  -w <senha>         senha (bind simples, ou NTLM se -d for dado)
  -H <nthash>        NT hash (32 hex) para PASS-THE-HASH via NTLM

BUSCA
  -b <baseDN>        base da busca (auto-detecta pelo rootDSE se omitido)
  -f <filtro>        filtro RFC 4515 (padrão: (objectClass=*))
  atributos          lista de atributos após as flags (padrão: todos)
  -scope <s>         base|one|sub                                (padrão: sub)
  -page <n>          tamanho da página (0 desliga; padrão: 1000, fura o limite do AD)

PRESETS (-preset <nome>)
  rootdse            só o rootDSE (naming contexts, functional level) — bom anônimo
  users              todas as contas de usuário (sAMAccountName, description, SPN…)
  computers          contas de computador
  spns               contas com servicePrincipalName (alvos de Kerberoast)
  asrep              contas com pré-auth desabilitada (AS-REP roast)
  admins             membros de grupos administrativos
  adcs               templates de certificado (detecção de ESC1: flags, EKU, assinaturas)
  adcs-ca            autoridades certificadoras publicadas e os templates que cada uma emite
  delegation         contas com delegação: unconstrained, constrained e RBCD (impersonação Kerberos)
  dmsa               dMSA do Server 2025 (BadSuccessor / CVE-2025-53779)
  maq                ms-DS-MachineAccountQuota + política de lockout (planejar RBCD e spray)

SAÍDA
  -o <arquivo>       grava a saída (formato LDIF-like)
  -json              NDJSON no stdout (begin/entry/user/host/end), progresso no stderr
  -q                 só os valores essenciais
  -h, --help         esta ajuda

EXEMPLOS
  # rootDSE anônimo (ctf-07/339)
  ldapenum -s 172.20.2.67 -preset rootdse

  # enumerar usuários com bind simples
  ldapenum -s 172.20.2.67 -D 'CN=svc,CN=Users,DC=corp-a,DC=lab' -w 'Senha123' -preset users

  # PASS-THE-HASH (o caso do ldapq.py): ler a Configuration NC com o NT hash
  ldapenum -s 172.20.2.67 -u svc_scada -d corp-a.lab -H <nthash> \
           -b 'CN=Configuration,DC=corp-a,DC=lab' -f '(objectClass=pKICertificateTemplate)'

  # Kerberoastable via Global Catalog
  ldapenum -s 172.20.2.67 -gc -u svc_scada -d corp-a.lab -H <nthash> -preset spns

  # NDJSON para o motor (a saída de texto some do stdout; o stderr continua igual)
  ldapenum -s 172.20.2.67 -preset computers -json | jq -c .
`, version)
}

func die(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintf(os.Stderr, "ldapenum: %s\n", msg)
	fmt.Fprintln(os.Stderr, `tente "ldapenum -h"`)
	jsonEnd(false, msg)
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{scope: "sub", pageSize: 1000, timeout: 10 * time.Second}
	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch a {
		case "-h", "--help":
			usage()
			os.Exit(0)
		case "-s", "-host":
			o.host = next(&i, a)
		case "-p", "-port":
			o.port, _ = strconv.Atoi(next(&i, a))
		case "-tls", "-ssl":
			o.tls = true
		case "-gc":
			o.gc = true
		case "-b", "-base":
			o.baseDN = next(&i, a)
		case "-D":
			o.bindDN = next(&i, a)
		case "-u", "-user":
			o.user = next(&i, a)
		case "-d", "-domain":
			o.domain = next(&i, a)
		case "-w", "-pass":
			o.password = next(&i, a)
		case "-H", "-hash":
			o.ntHash = strings.TrimSpace(next(&i, a))
		case "-f", "-filter":
			o.filter = next(&i, a)
		case "-scope":
			o.scope = next(&i, a)
		case "-page":
			o.pageSize, _ = strconv.Atoi(next(&i, a))
		case "-preset":
			o.preset = next(&i, a)
		case "-timeout":
			v, _ := strconv.Atoi(next(&i, a))
			o.timeout = time.Duration(v) * time.Second
		case "-o":
			o.outFile = next(&i, a)
		case "-json", "--json":
			o.jsonOut = true
		case "-q":
			o.quiet = true
		default:
			if strings.HasPrefix(a, "-") {
				die("opção desconhecida: %s", a)
			}
			o.attrs = append(o.attrs, a)
		}
	}
	if o.host == "" {
		usage()
		fmt.Fprintln(os.Stderr, "\nldapenum: falta -s <ip>")
		os.Exit(2)
	}
	if o.port == 0 {
		switch {
		case o.gc && o.tls:
			o.port = 3269
		case o.gc:
			o.port = 3268
		case o.tls:
			o.port = 636
		default:
			o.port = 389
		}
	}
	return o
}

func applyPreset(o *options) (scope int, base string) {
	scope = scopeMap(o.scope)
	base = o.baseDN
	switch o.preset {
	case "":
	case "rootdse":
		o.filter, scope, base = "(objectClass=*)", scopeBase, ""
		if len(o.attrs) == 0 {
			o.attrs = []string{"defaultNamingContext", "rootDomainNamingContext",
				"configurationNamingContext", "namingContexts", "dnsHostName",
				"domainFunctionality", "supportedSASLMechanisms"}
		}
	case "users":
		o.filter = "(&(objectCategory=person)(objectClass=user))"
		defAttrs(o, "sAMAccountName", "userPrincipalName", "description", "memberOf",
			"servicePrincipalName", "userAccountControl", "adminCount", "lastLogon")
	case "computers":
		o.filter = "(objectClass=computer)"
		defAttrs(o, "sAMAccountName", "dNSHostName", "operatingSystem", "userAccountControl")
	case "spns":
		o.filter = "(&(objectClass=user)(servicePrincipalName=*))"
		defAttrs(o, "sAMAccountName", "servicePrincipalName", "memberOf")
	case "asrep":
		o.filter = "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
		defAttrs(o, "sAMAccountName", "userAccountControl")
	case "admins":
		o.filter = "(&(objectClass=user)(adminCount=1))"
		defAttrs(o, "sAMAccountName", "memberOf", "description")
	case "adcs":
		o.filter = "(objectClass=pKICertificateTemplate)"
		defAttrs(o, "cn", "displayName", "msPKI-Certificate-Name-Flag",
			"msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "msPKI-RA-Signature",
			"msPKI-Template-Schema-Version", "pKIExtendedKeyUsage", "revision",
			"whenCreated", "whenChanged")
		if base != "" && !strings.Contains(strings.ToLower(base), "cn=configuration") {
			base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration," + base
		}
	case "adcs-ca":
		o.filter = "(objectClass=pKIEnrollmentService)"
		defAttrs(o, "cn", "dNSHostName", "certificateTemplates", "cACertificateDN", "flags")
		if base != "" && !strings.Contains(strings.ToLower(base), "cn=configuration") {
			base = "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration," + base
		}
	case "delegation":
		o.filter = "(|(userAccountControl:1.2.840.113556.1.4.803:=524288)" +
			"(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))"
		defAttrs(o, "sAMAccountName", "userAccountControl", "msDS-AllowedToDelegateTo",
			"msDS-AllowedToActOnBehalfOfOtherIdentity", "servicePrincipalName")
	case "dmsa":
		o.filter = "(objectClass=msDS-DelegatedManagedServiceAccount)"
		defAttrs(o, "sAMAccountName", "msDS-ManagedAccountPrecededByLink",
			"msDS-GroupMSAMembership", "msDS-SupportedEncryptionTypes", "userAccountControl")
	case "maq":
		o.filter, scope = "(objectClass=*)", scopeBase
		defAttrs(o, "ms-DS-MachineAccountQuota", "lockoutThreshold",
			"lockoutObservationWindow", "maxPwdAge", "minPwdLength", "dsHeuristics")
	default:
		die("preset desconhecido: %s (rootdse|users|computers|spns|asrep|admins|adcs|adcs-ca|delegation|dmsa|maq)", o.preset)
	}
	if o.filter == "" {
		o.filter = "(objectClass=*)"
	}
	return scope, base
}

func defAttrs(o *options, def ...string) {
	if len(o.attrs) == 0 {
		o.attrs = def
	}
}

func scopeMap(s string) int {
	switch s {
	case "base":
		return scopeBase
	case "one":
		return scopeOne
	default:
		return scopeSub
	}
}

func main() {
	o := parseArgs(os.Args[1:])
	scope, base := applyPreset(o)

	if o.jsonOut {
		jsonBegin(os.Args[1:])
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if jsonOut {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigCh
			jsonEnd(false, "interrompido por sinal")
			os.Exit(130)
		}()
	}

	addr := fmt.Sprintf("%s:%d", o.host, o.port)
	conn, err := dialLDAP(ctx, addr, o.tls, o.timeout)
	if err != nil {
		die("conexão com %s falhou: %v", addr, err)
	}
	defer conn.c.Close()

	authDesc := "anônimo"
	switch {
	case o.ntHash != "" || (o.user != "" && o.domain != "" && o.password != ""):
		var nt []byte
		if o.ntHash != "" {
			nt, err = hex.DecodeString(o.ntHash)
			if err != nil || len(nt) != 16 {
				die("NT hash inválido (esperado 32 hex): %v", err)
			}
			authDesc = fmt.Sprintf("NTLM pass-the-hash (%s\\%s)", o.domain, o.user)
		} else {
			h := ntlmBytes(o.password)
			nt = h[:]
			authDesc = fmt.Sprintf("NTLM (%s\\%s)", o.domain, o.user)
		}
		if err := conn.bindNTLM(nt, o.user, o.domain); err != nil {
			die("%v", err)
		}
	case o.bindDN != "":
		if err := conn.bindSimple(o.bindDN, o.password); err != nil {
			die("%v", err)
		}
		authDesc = "bind simples (" + o.bindDN + ")"
	case o.user != "" && o.password != "":
		dn := o.user
		if o.domain != "" && !strings.Contains(dn, "@") {
			dn = o.user + "@" + o.domain
		}
		if err := conn.bindSimple(dn, o.password); err != nil {
			die("%v", err)
		}
		authDesc = "bind simples (" + dn + ")"
	default:
		if err := conn.bindAnonymous(); err != nil {
			die("bind anônimo falhou: %v", err)
		}
	}
	fmt.Fprintf(os.Stderr, "[*] conectado a %s — %s\n", addr, authDesc)

	if base == "" && o.preset != "rootdse" {
		base = detectBaseDN(conn)
		if base != "" {
			fmt.Fprintf(os.Stderr, "[*] baseDN detectada: %s\n", base)
		}
		switch o.preset {
		case "adcs":
			base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration," + base
		case "adcs-ca":
			base = "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration," + base
		}
		if base != "" && (o.preset == "adcs" || o.preset == "adcs-ca") {
			fmt.Fprintf(os.Stderr, "[*] base do preset: %s\n", base)
		}
	}

	if jsonOut {
		adcsHost = o.host
		conn.onEntry = func(e entry) { emitEntry(e, o.domain) }
	}
	if o.preset == "adcs" || o.preset == "adcs-ca" {
		carregarTemplatesPublicados(conn, base)
	}
	entries, err := conn.search(base, scope, o.filter, o.attrs, o.pageSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] busca: %v\n", err)
	}
	printEntries(o, entries)
	fmt.Fprintf(os.Stderr, "[*] %d entrada(s)\n", len(entries))
	if err != nil {
		jsonEnd(false, err.Error())
	} else {
		jsonEnd(true, "")
	}
}

func carregarTemplatesPublicados(conn *ldapConn, base string) {
	cfg := base
	if i := strings.Index(strings.ToLower(cfg), "cn=configuration,"); i >= 0 {
		cfg = cfg[i:]
	} else if d := dominioDaBase(cfg); d != "" {
		cfg = "CN=Configuration," + d
	} else {
		return
	}
	es, err := conn.search("CN=Enrollment Services,CN=Public Key Services,CN=Services,"+cfg,
		scopeSub, "(objectClass=pKIEnrollmentService)", []string{"cn", "certificateTemplates"}, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] não consegui listar templates publicados: %v\n", err)
		return
	}
	set := map[string]bool{}
	for _, e := range es {
		for _, t := range e.Attrs["certificateTemplates"] {
			set[strings.ToLower(strings.TrimSpace(t))] = true
		}
	}
	if len(set) == 0 {
		return
	}
	templatesPublicados = set
	fmt.Fprintf(os.Stderr, "[*] %d template(s) publicado(s) por %d CA(s) — os não publicados não são achado\n",
		len(set), len(es))
}

func dominioDaBase(dn string) string {
	parts := strings.Split(dn, ",")
	var dcs []string
	for _, p := range parts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "dc=") {
			dcs = append(dcs, strings.TrimSpace(p))
		}
	}
	return strings.Join(dcs, ",")
}

func detectBaseDN(conn *ldapConn) string {
	es, err := conn.search("", scopeBase, "(objectClass=*)",
		[]string{"defaultNamingContext", "namingContexts"}, 0)
	if err != nil || len(es) == 0 {
		return ""
	}
	if v := es[0].Attrs["defaultNamingContext"]; len(v) > 0 {
		return v[0]
	}
	for _, nc := range es[0].Attrs["namingContexts"] {
		if strings.HasPrefix(strings.ToUpper(nc), "DC=") {
			return nc
		}
	}
	return ""
}

func printEntries(o *options, entries []entry) {
	var out *os.File
	if o.outFile != "" {
		f, err := os.Create(o.outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] -o: %v\n", err)
		} else {
			out = f
			defer f.Close()
		}
	}
	writeLine := func(s string) {
		if !jsonOut {
			fmt.Println(s)
		}
		if out != nil {
			fmt.Fprintln(out, s)
		}
	}
	for _, e := range entries {
		writeLine("dn: " + e.DN)
		keys := make([]string, 0, len(e.Attrs))
		for k := range e.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range e.Attrs[k] {
				writeLine(fmt.Sprintf("%s: %s", k, printable(v)))
			}
		}
		writeLine("")
	}
}

func printable(s string) string {
	for _, c := range s {
		if c < 32 && c != '\t' || c == 127 {
			return "0x" + hex.EncodeToString([]byte(s))
		}
	}
	return s
}
