package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.0"

var stderrW = os.Stderr

type opcoes struct {
	url       string
	porta     int
	key       string
	bearer    string
	fromJS    string
	email     string
	senha     string
	tabelas   string
	limite    int
	out       string
	ver       string
	conc      int
	timeout   time.Duration
	auto      bool
	recon     bool
	tables    bool
	dump      bool
	storage   bool
	functions bool
	signup    bool
	write     bool
	all       bool
	verbose   bool
}

func usage() {
	fmt.Fprintf(os.Stderr, `supaprobe %s — auditoria de instância Supabase (PostgREST, GoTrue, Storage, Functions)

Numa aplicação Supabase o navegador fala direto com o banco. A chave "anon" é
pública por desenho, e a única coisa entre um visitante e a tabela é a Row Level
Security. Esta ferramenta mede exatamente isso: quais relações a chave pública
alcança, quantas linhas cada uma tem e quais colunas ela entrega.

USO
  supaprobe -u <alvo> [-p <porta>] [-k <chave>] [modos] [opções]
  supaprobe -from-js <arquivo|url>            # descobre url e chave no front-end

ALVO
  -u, -url <alvo>     nome, IP ou URL da instância — alvo-a.lab, alvo-a.lab:8000,
                      172.20.9.10, https://<ref>.supabase.co, http://alvo:8000/painel
  -p, -porta <n>      porta do alvo                                    (padrão: 80)
                      443 implica https; porta escrita junto do alvo vence esta flag
  -k, -key <chave>    chave anon/publishable (eyJ..., sb_publishable_...)
  -bearer <jwt>       token de sessão já obtido (compara anon x authenticated)
  -from-js <alvo>     lê um bundle JS/HTML (arquivo local ou URL) e extrai a URL
                      da instância e as chaves; com -u ausente, usa o que achar

MODOS
  -auto               ENTRA NO ALVO e procura sozinho: baixa o HTML da raiz, segue
                      os <script src>, lê os bundles e extrai a instância Supabase
                      e as chaves. A instância costuma ser OUTRO host — o alvo
                      serve a aplicação, o Supabase serve o banco —, e o autodetect
                      segue esse salto. Roda junto do -all, e também sozinho quando
                      o alvo informado não se identifica como Supabase.
  -recon              identifica a instância, classifica a chave, lê
                      /auth/v1/settings e tenta a spec OpenAPI          (padrão)
  -tables             enumera relações e mede o veredito de RLS de cada uma
  -dump               baixa uma AMOSTRA das relações legíveis
  -storage            lista buckets e objetos
  -functions          descobre Edge Functions e quais dispensam JWT
  -all                auto + recon + tables + storage + functions

MODOS INTRUSIVOS (escrevem no alvo; exigem a flag)
  -signup             cria uma conta e REFAZ a leitura como authenticated.
                      Prova o engano de RLS mais comum: política escrita como
                      "authenticated pode ver" não protege nada quando qualquer
                      pessoa pode virar authenticated.
  -write              testa a política de INSERT gravando UMA linha marcada
                      numa tabela legível. Nunca há UPDATE nem DELETE.

OPÇÕES
  -tabelas <lista>    nomes a testar, separados por vírgula (troca a wordlist)
  -email <e>          e-mail do -signup            (padrão: gerado, @exemplo.invalid)
  -senha <s>          senha do -signup             (padrão: gerada)
  -limite <n>         linhas por amostra no -dump                    (padrão: 5)
  -out <dir>          grava a amostra de cada relação legível em <dir>/<tabela>.json,
                      mais um indice.json com instância, chave e comandos
  -ver <dir>          VER DADOS COLETADOS: relê uma coleta anterior e imprime o
                      índice; com -tabelas <nome>, despeja o conteúdo. Não toca na
                      rede — serve depois de a instância sair do ar
  -c <n>              requisições simultâneas                        (padrão: 8)
  -timeout <s>        timeout por requisição                         (padrão: 15)
  -v                  mostra cada requisição no stderr
  -json               NDJSON em stdout (contrato em ../EVENTOS.md)
  -h, --help          esta ajuda

O QUE CADA RESPOSTA SIGNIFICA
  200/206 na tabela     RLS ausente ou política permissiva — a relação é PÚBLICA.
                        O Content-Range traz a contagem: mede o vazamento sem
                        baixar o vazamento.
  401/403 + 42501       a relação EXISTE e a RLS barrou. É a resposta certa — e
                        ainda assim confirma o nome para o inventário.
  404 + PGRST205        a relação não existe no schema exposto.

EXEMPLOS
  # o caminho curto: informe o alvo e deixe ele achar o resto
  supaprobe -u alvo-a.lab -all

  # só a descoberta, sem tocar no banco
  supaprobe -u alvo-a.lab -auto

  # o gateway self-hosted não fica na 80
  supaprobe -u alvo-a.lab -p 8000 -k eyJhbGciOi... -all

  # o caminho real: a chave estava no bundle do front-end
  supaprobe -from-js https://alvo.lab/assets/index.js -all

  # instância e chave já conhecidas
  supaprobe -u https://abcdefghijklmnopqrst.supabase.co -k eyJhbGciOi... -all

  # a porta pode vir junto do alvo, como se digita
  supaprobe -u 172.20.9.10:8000 -k eyJhbGciOi... -tables -dump

  # provar o engano do "authenticated" (cria conta no alvo)
  supaprobe -u http://alvo.lab:8000 -k eyJ... -tables -signup

  # guardar o que foi lido e revisar depois, sem tocar no alvo de novo
  supaprobe -u alvo-a.lab -all -dump -out ctf-01/loot/supabase
  supaprobe -ver ctf-01/loot/supabase
  supaprobe -ver ctf-01/loot/supabase -tabelas access_logs

  # alimentar o motor
  supaprobe -u http://alvo.lab:8000 -k eyJ... -all -json | jq -c .
`, version)
}

func die(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	finish(false, msg)
	fmt.Fprintf(os.Stderr, "supaprobe: %s\n", msg)
	fmt.Fprintln(os.Stderr, `tente "supaprobe -h"`)
	os.Exit(2)
}

func main() {
	o := opcoes{limite: 5, conc: 8, timeout: 15 * time.Second}
	argv := os.Args[1:]
	next := func(i *int, nome string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", nome)
		}
		*i++
		return argv[*i]
	}
	for i := 0; i < len(argv); i++ {
		switch a := argv[i]; a {
		case "-h", "--help":
			usage()
			os.Exit(0)
		case "-u", "-url":
			o.url = next(&i, a)
		case "-k", "-key":
			o.key = next(&i, a)
		case "-p", "-porta":
			n, err := strconv.Atoi(next(&i, a))
			if err != nil || n < 1 || n > 65535 {
				die("-p exige uma porta válida (1-65535)")
			}
			o.porta = n
		case "-bearer":
			o.bearer = next(&i, a)
		case "-from-js":
			o.fromJS = next(&i, a)
		case "-tabelas":
			o.tabelas = next(&i, a)
		case "-out":
			o.out = next(&i, a)
		case "-ver":
			o.ver = next(&i, a)
		case "-email":
			o.email = next(&i, a)
		case "-senha":
			o.senha = next(&i, a)
		case "-limite":
			n, err := strconv.Atoi(next(&i, a))
			if err != nil || n < 1 {
				die("-limite exige um inteiro positivo")
			}
			o.limite = n
		case "-c":
			n, err := strconv.Atoi(next(&i, a))
			if err != nil || n < 1 {
				die("-c exige um inteiro positivo")
			}
			o.conc = n
		case "-timeout":
			n, err := strconv.Atoi(next(&i, a))
			if err != nil || n < 1 {
				die("-timeout exige segundos (inteiro positivo)")
			}
			o.timeout = time.Duration(n) * time.Second
		case "-auto":
			o.auto = true
		case "-recon":
			o.recon = true
		case "-tables":
			o.tables = true
		case "-dump":
			o.dump = true
		case "-storage":
			o.storage = true
		case "-functions":
			o.functions = true
		case "-signup":
			o.signup = true
		case "-write":
			o.write = true
		case "-all":
			o.all = true
		case "-v":
			o.verbose = true
		case "-json":
			jsonOut = true
		default:
			die("opção desconhecida: %s", a)
		}
	}
	if o.all {
		o.auto = true
		o.recon, o.tables, o.storage, o.functions = true, true, true, true
	}
	if !o.auto && !o.recon && !o.tables && !o.dump && !o.storage && !o.functions && !o.signup && !o.write {
		o.recon = true
	}
	if o.ver != "" {
		if err := verColeta(o.ver, strings.Split(o.tabelas, ",")); err != nil {
			die("%v", err)
		}
		return
	}
	if o.url == "" && o.fromJS == "" {
		die("informe a instância com -u, ou o front-end com -from-js")
	}

	emitBegin(os.Args[1:])
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := rodar(ctx, &o); err != nil {
		finish(false, err.Error())
		fmt.Fprintf(os.Stderr, "supaprobe: %v\n", err)
		os.Exit(1)
	}
	finish(true, "")
}

func rodar(ctx context.Context, o *opcoes) error {
	if o.fromJS != "" {
		if err := descobrirNoFrontEnd(ctx, o); err != nil {
			return err
		}
	}
	if o.url == "" {
		return fmt.Errorf("nenhum alvo — nem por -u nem no front-end analisado")
	}
	alvo, err := normalizarAlvo(o.url, o.porta)
	if err != nil {
		return err
	}
	o.url = alvo

	c := novoCliente(o.url, o.key, o.timeout, o.verbose)
	c.bearer = o.bearer

	inst := c.identificar(ctx)

	if inst.ErroRede != nil {
		causa, saida := explicarErroDeRede(o.url, inst.ErroRede)
		return fmt.Errorf("%s — %s", causa, saida)
	}

	if o.auto || (!inst.EhSupabase && o.key == "") {
		d := autodetectar(ctx, c, o)
		if d.Chave != "" && o.key == "" {
			o.key = d.Chave
		}
		if d.Instancia != "" && d.Instancia != o.url {
			nova, err := normalizarAlvo(d.Instancia, 0)
			if err == nil {
				info("autodetect: seguindo para a instância %s (o alvo %s serve a aplicação)", nova, o.url)
				o.url = nova
			}
		}
		if d.Instancia != "" || d.Chave != "" {
			c = novoCliente(o.url, o.key, o.timeout, o.verbose)
			c.bearer = o.bearer
			inst = c.identificar(ctx)
		}
	}
	if o.recon {
		relatarInstancia(inst, o)
	}
	if inst.ErroRede != nil {
		causa, saida := explicarErroDeRede(o.url, inst.ErroRede)
		return fmt.Errorf("%s — %s", causa, saida)
	}
	if !inst.EhSupabase {
		achado("info", "supabase-ausente", "o alvo não parece uma instância Supabase",
			o.url+" RESPONDEU, mas não como PostgREST/GoTrue/Storage em nenhum dos endpoints "+
				"conhecidos (/rest/v1/, /auth/v1/health, /storage/v1/version). Se a aplicação for a "+
				"casca e o banco estiver em outro endereço, use -auto para procurar a instância no "+
				"front-end.", o.url)
		return nil
	}

	var spec string
	if o.recon || o.tables {
		spec = lerSpec(ctx, c, o)
		if spec == "" {
			lerSpecFallback(ctx, c, o)
		}
	}
	if o.recon {
		relatarAuth(ctx, c, o)
	}

	var acessos []Acesso
	if o.tables || o.dump || o.write {
		acessos = auditarTabelas(ctx, c, o, spec)
	}
	if o.dump {
		despejar(ctx, c, o, acessos)
		gravarIndice(o)
	}
	if o.storage {
		auditarStorage(ctx, c, o)
	}
	if o.functions {
		auditarFuncoes(ctx, c, o, spec)
	}
	if o.signup {
		testarCadastro(ctx, c, o, acessos)
	}
	if o.write {
		testarEscrita(ctx, c, o, acessos)
	}
	return nil
}

func relatarInstancia(inst Instancia, o *opcoes) {
	info("instância: %s", inst.URL)
	for _, e := range inst.Evidencia {
		info("  · %s", e)
	}
	if inst.EhSupabase {
		det := strings.Join(inst.Evidencia, "; ")
		emit("http", ev{"url": inst.URL + "/rest/v1/", "status": 200})
		achado("info", "supabase-instancia", "instância Supabase confirmada em "+inst.URL, det, inst.URL)
	}

	if o.key == "" {
		info("sem chave: só os endpoints públicos serão testados (-k para o resto)")
		return
	}
	k := lerChave(o.key)
	info("chave: %s", o.key)
	info("       formato %s, papel %s%s", k.Formato, orDesconhecido(k.Papel), refSuffix(k))
	switch {
	case k.Papel == "service_role" || k.Formato == "secret":
		achado("crit", "supabase-service-role",
			"a chave em uso é service_role — ela BYPASSA a Row Level Security",
			"esta chave dá acesso administrativo ao banco inteiro, ignorando toda política. "+
				"Ela nunca deveria sair do servidor; se veio de um bundle, de um repositório ou de "+
				"uma variável de ambiente exposta, o comprometimento já aconteceu e a rotação da "+
				"chave é a primeira ação.", o.url)
	case k.Expirada:
		achado("low", "supabase-chave-expirada", "a chave anon está expirada",
			"expirou em "+k.Expira.Format(time.RFC3339)+"; os testes abaixo vão falhar por autenticação, não por política", o.url)
	}
}

func refSuffix(k Chave) string {
	if k.Ref == "" {
		return ""
	}
	return ", projeto " + k.Ref
}

func orDesconhecido(s string) string {
	if s == "" {
		return "desconhecido"
	}
	return s
}

func lerSpecFallback(ctx context.Context, c *cliente, o *opcoes) {
	if r, err := c.get(ctx, "/rest-admin/v1/schema_cache", nil); err == nil && r.Status == 200 &&
		(strings.Contains(r.Corpo, "dbTables") || strings.Contains(r.Corpo, "dbRoutines")) {
		achado("high", "supabase-schema-cache-exposto",
			"o cache de schema do PostgREST admin (/rest-admin/v1/schema_cache) respondeu à chave em uso",
			"ele lista tabelas e funções do banco mesmo quando a OpenAPI está trancada: "+clip(r.Corpo, 600),
			o.url+"/rest-admin/v1/schema_cache", curlComChave(o, "/rest-admin/v1/schema_cache")+" | jq .")
	}
	q := `{"query":"query{__schema{types{name kind}}}"}`
	if r, err := c.req(ctx, "POST", "/graphql/v1", []byte(q), map[string]string{"Content-Type": "application/json"}); err == nil &&
		r.Status == 200 && strings.Contains(r.Corpo, `"data"`) && strings.Contains(r.Corpo, "__schema") &&
		strings.Contains(r.Corpo, `"types"`) {
		achado("med", "supabase-graphql-introspeccao",
			"a introspecção GraphQL (/graphql/v1) respondeu à chave em uso",
			"tabelas viram OBJECT types, RPC vira Query/Mutation e colunas viram fields — o schema é "+
				"reconstruível mesmo com a OpenAPI trancada.",
			o.url+"/graphql/v1",
			"curl -s "+o.url+"/graphql/v1 -H 'apikey: <chave>' -H 'Content-Type: application/json' -d '"+q+"' | jq .")
	}
}

func lerSpec(ctx context.Context, c *cliente, o *opcoes) string {
	r, err := c.get(ctx, "/rest/v1/", nil)
	if err != nil || r.Status != 200 {
		return ""
	}
	tabs := tabelasDaSpec(r.Corpo)
	if len(tabs) == 0 {
		return ""
	}
	achado("med", "supabase-openapi-exposto",
		fmt.Sprintf("a especificação OpenAPI responde à chave em uso e descreve %d relação(ões)", len(tabs)),
		"com a spec, o schema inteiro (tabelas, colunas e tipos) é legível por quem tiver a chave "+
			"pública — não sobra o que adivinhar. Relações: "+clip(strings.Join(tabs, " "), 600),
		o.url+"/rest/v1/", curlComChave(o, "/rest/v1/")+" | jq .")
	return r.Corpo
}

func relatarAuth(ctx context.Context, c *cliente, o *opcoes) {
	cfg, err := c.authSettings(ctx)
	if err != nil {
		return
	}
	provs := cfg.provedoresAtivos()
	info("auth: cadastro %s, autoconfirmação de e-mail %s, provedores: %s",
		simNao(!cfg.DisableSignup), simNao(cfg.MailerAutoconfim), strings.Join(provs, " "))

	emit("http", ev{"url": o.url + "/auth/v1/settings", "status": 200})

	switch {
	case !cfg.DisableSignup && cfg.MailerAutoconfim:
		achado("high", "supabase-signup-aberto",
			"cadastro aberto E com autoconfirmação: qualquer visitante vira authenticated na hora",
			"disable_signup=false e mailer_autoconfirm=true. Toda política de RLS escrita como "+
				"\"authenticated pode ver\" — o engano mais comum, porque PARECE restritiva — não "+
				"protege nada aqui: basta um POST em /auth/v1/signup. Rode com -signup para medir "+
				"o que muda de papel.",
			o.url+"/auth/v1/settings",
			curlComChave(o, "/auth/v1/signup", "-X", "POST", "-H", "'Content-Type: application/json'", "-d", `'{"email":"a@b.invalid","password":"..."}'`))
	case !cfg.DisableSignup:
		achado("med", "supabase-signup-aberto",
			"cadastro aberto (com confirmação de e-mail exigida)",
			"disable_signup=false: contas podem ser criadas por qualquer um, mas só viram "+
				"authenticated depois da confirmação. Provedores externos habilitados podem contornar "+
				"essa etapa: "+strings.Join(provs, " "),
			o.url+"/auth/v1/settings")
	}
	if !cfg.MFAEnabled {
		info("  · MFA desabilitado")
	}
}

func simNao(b bool) string {
	if b {
		return "sim"
	}
	return "não"
}

func auditarTabelas(ctx context.Context, c *cliente, o *opcoes, spec string) []Acesso {
	nomes := tabelasComuns
	origem := "wordlist embutida"
	switch {
	case o.tabelas != "":
		nomes, origem = strings.Split(o.tabelas, ","), "lista informada"
	case spec != "":
		if t := tabelasDaSpec(spec); len(t) > 0 {
			nomes, origem = t, "especificação OpenAPI"
		}
	}
	for i := range nomes {
		nomes[i] = strings.TrimSpace(nomes[i])
	}
	info("testando %d relação(ões) (%s)…", len(nomes), origem)
	emitLog("info", fmt.Sprintf("enumerando %d relação(ões) pela %s", len(nomes), origem))

	acessos := enumerar(ctx, c, nomes, o.conc)

	var legiveis, protegidas []Acesso
	for _, a := range acessos {
		switch {
		case a.Legivel:
			legiveis = append(legiveis, a)
		case a.Existe:
			protegidas = append(protegidas, a)
		}
	}

	for _, a := range legiveis {
		sev, extra := "high", ""
		sensiveis := colunasSensiveisDe(a.Colunas)
		if len(sensiveis) > 0 {
			sev = "crit"
			extra = "; colunas sensíveis expostas: " + strings.Join(sensiveis, ", ")
		}
		if a.Linhas == 0 {
			sev = "med"
		}
		det := fmt.Sprintf("a chave pública lê %s sem autenticação (%s)%s. Colunas: %s",
			a.Tabela, linhasEmTexto(a.Linhas), extra, clip(strings.Join(a.Colunas, ", "), 300))
		if a.Amostra != "" {
			det += ". Primeira linha: " + a.Amostra
		}
		achado(sev, "supabase-rls-ausente", "relação PÚBLICA: "+a.Tabela+" ("+linhasEmTexto(a.Linhas)+")",
			det, o.url+"/rest/v1/"+a.Tabela,
			curlComChave(o, "/rest/v1/"+a.Tabela+"?select=*&limit=5"))
		emit("http", ev{"url": o.url + "/rest/v1/" + a.Tabela, "status": a.Status, "len": len(a.Amostra)})
	}

	if len(protegidas) > 0 {
		var nomes []string
		for _, a := range protegidas {
			nomes = append(nomes, a.Tabela)
		}
		achado("low", "supabase-schema-vazado",
			fmt.Sprintf("%d relação(ões) existem e estão protegidas — mas o nome vazou", len(protegidas)),
			"o PostgREST distingue \"não existe\" (PGRST205) de \"sem permissão\" (42501), então o "+
				"schema é enumerável mesmo com a RLS funcionando. É inventário para o próximo passo, "+
				"não vazamento de dado: "+strings.Join(nomes, " "), o.url+"/rest/v1/")
	}

	info("→ %d pública(s), %d protegida(s), %d inexistente(s)",
		len(legiveis), len(protegidas), len(acessos)-len(legiveis)-len(protegidas))
	return acessos
}

func linhasEmTexto(n int) string {
	if n < 0 {
		return "contagem desconhecida"
	}
	return itoa(n) + " linha(s)"
}

func despejar(ctx context.Context, c *cliente, o *opcoes, acessos []Acesso) {
	for _, a := range acessos {
		if !a.Legivel || a.Linhas == 0 {
			continue
		}
		corpo, err := c.dump(ctx, a.Tabela, o.limite)
		if err != nil {
			continue
		}
		info("--- %s (amostra de %d) ---\n%s", a.Tabela, o.limite, clip(corpo, 2000))
		arq := salvarColeta(o, a.Tabela, corpo, a.Linhas)
		lootEv := ev{
			"key": a.Tabela, "preview": clip(corpo, 4000), "bytes": len(corpo),
			"path": o.url + "/rest/v1/" + a.Tabela,
		}
		if arq != "" {
			lootEv["path"] = arq
			lootEv["url"] = o.url + "/rest/v1/" + a.Tabela
			info("    amostra gravada em %s", arq)
		}
		emit("loot", lootEv)
		for _, e := range emailsDe(corpo) {
			emit("user", ev{"user": e, "source": "supaprobe:" + a.Tabela})
		}
	}
}

func auditarStorage(ctx context.Context, c *cliente, o *opcoes) {
	buckets, status, _ := c.listarBuckets(ctx)
	if status == 200 {
		achado("high", "supabase-storage-listavel",
			fmt.Sprintf("a chave em uso LISTA os %d bucket(s) do projeto", len(buckets)),
			"listar buckets é operação de dono; com a chave pública isso significa política de "+
				"storage aberta e inventário completo do armazenamento exposto",
			o.url+"/storage/v1/bucket", curlComChave(o, "/storage/v1/bucket"))
	}

	nomes := map[string]bool{}
	for _, b := range buckets {
		nomes[firstNonEmpty(b.Name, b.ID)] = b.Public
	}
	if len(nomes) == 0 {
		info("listagem de buckets negada (%d) — sondando nomes comuns…", status)
		for _, n := range bucketsComuns {
			if ctx.Err() != nil {
				return
			}
			if existe, _, _ := c.sondarBucket(ctx, n); existe {
				nomes[n] = false
			}
		}
	}

	for n, publico := range nomes {
		objs, st, _ := c.listarObjetos(ctx, n, 100)
		if st != 200 {
			info("bucket %s: existe, listagem negada (%d)", n, st)
			continue
		}
		sev := "med"
		if publico {
			sev = "high"
		}
		var exemplos []string
		for i, ob := range objs {
			if i >= 5 {
				break
			}
			exemplos = append(exemplos, ob.Name)
		}
		det := fmt.Sprintf("%d objeto(s) listáveis sem autenticação", len(objs))
		if publico {
			det += "; o bucket é PÚBLICO, então cada objeto tem URL permanente e sem chave"
		}
		if len(exemplos) > 0 {
			det += ". Exemplos: " + strings.Join(exemplos, ", ")
		}
		achado(sev, "supabase-bucket-exposto", "bucket listável: "+n, det,
			c.urlPublica(n, ""), curlComChave(o, "/storage/v1/object/list/"+n,
				"-X", "POST", "-H", "'Content-Type: application/json'", "-d", `'{"prefix":"","limit":100}'`))
		for i, ob := range objs {
			if i >= 20 {
				break
			}
			emit("loot", ev{"path": c.urlPublica(n, ob.Name), "key": n + "/" + ob.Name})
		}
	}
}

func auditarFuncoes(ctx context.Context, c *cliente, o *opcoes, spec string) {
	if rpcs := funcoesDaSpec(spec); len(rpcs) > 0 {
		achado("med", "supabase-rpc-exposta",
			fmt.Sprintf("%d função(ões) RPC declaradas na Data API", len(rpcs)),
			"função exposta roda no banco com o papel de quem chamou; uma marcada SECURITY DEFINER "+
				"executa com o dono e contorna a RLS por desenho: "+strings.Join(rpcs, " "),
			o.url+"/rest/v1/rpc/")
	}

	var abertas, protegidas []string
	for _, n := range funcoesComuns {
		if ctx.Err() != nil {
			return
		}
		existe, exigeJWT, st := c.sondarFuncao(ctx, n)
		if !existe {
			continue
		}
		if exigeJWT {
			protegidas = append(protegidas, n)
			continue
		}
		abertas = append(abertas, n)
		achado("high", "supabase-function-sem-jwt",
			"Edge Function executável sem autenticação: "+n,
			fmt.Sprintf("POST em /functions/v1/%s respondeu %d SEM chave nenhuma. Função roda com os "+
				"segredos do projeto no ambiente — um endpoint anônimo com acesso de servidor.", n, st),
			o.url+"/functions/v1/"+n,
			"curl -s -X POST "+o.url+"/functions/v1/"+n+" -d '{}'")
	}
	if len(protegidas) > 0 {
		info("funções que exigem JWT (comportamento correto): %s", strings.Join(protegidas, " "))
	}
	if len(abertas) == 0 && len(protegidas) == 0 {
		info("nenhuma Edge Function conhecida respondeu")
	}
}

func testarCadastro(ctx context.Context, c *cliente, o *opcoes, antes []Acesso) {
	email, senha := o.email, o.senha
	id := nonce()
	if email == "" {
		email = "supaprobe-" + id + "@exemplo.invalid"
	}
	if senha == "" {
		senha = "Supaprobe-" + id + "!aA1"
	}

	s, status, err := c.cadastrar(ctx, email, senha)
	if err != nil {
		emitLog("warn", "cadastro falhou: "+err.Error())
		return
	}
	if status >= 400 || s.AccessToken == "" {
		info("cadastro recusado (%d): %s", status, firstNonEmpty(s.Msg, s.ErrorCode))
		if s.User.ID != "" && s.AccessToken == "" {
			achado("low", "supabase-signup-sem-sessao",
				"a conta foi criada, mas sem sessão imediata",
				"o e-mail precisa ser confirmado antes de a conta virar authenticated — "+
					"é o comportamento correto. Conta criada: "+email, o.url+"/auth/v1/signup")
		}
		return
	}

	achado("high", "supabase-conta-criada",
		"conta criada e sessão emitida na hora: "+email,
		"o cadastro está aberto e autoconfirmado, então virar `authenticated` custa uma requisição. "+
			"A conta ficou no banco do alvo — informe-a no relatório para que o dono possa removê-la.",
		o.url+"/auth/v1/signup")
	emit("cred", ev{"user": email, "secret": senha, "type": "password",
		"target": o.url, "service": "supabase-auth", "valid": true})

	autenticado := *c
	autenticado.bearer = s.AccessToken
	novas := 0
	for _, a := range antes {
		if a.Legivel || !a.Existe {
			continue
		}
		if b := autenticado.testarTabela(ctx, a.Tabela); b.Legivel {
			novas++
			sens := colunasSensiveisDe(b.Colunas)
			sev := "high"
			if len(sens) > 0 {
				sev = "crit"
			}
			det := fmt.Sprintf("%s é negada para anon e LIBERADA para qualquer conta recém-criada (%s). "+
				"É a política escrita como \"authenticated pode ver\": parece restritiva, e não é — "+
				"authenticated aqui significa \"qualquer pessoa que se cadastrou\".",
				a.Tabela, linhasEmTexto(b.Linhas))
			if len(sens) > 0 {
				det += " Colunas sensíveis: " + strings.Join(sens, ", ")
			}
			achado(sev, "supabase-rls-authenticated",
				"RLS contornada com conta nova: "+a.Tabela, det, o.url+"/rest/v1/"+a.Tabela)
		}
	}
	info("como authenticated: %d relação(ões) antes negadas passaram a responder", novas)
}

func testarEscrita(ctx context.Context, c *cliente, o *opcoes, acessos []Acesso) {
	id := nonce()
	tentadas := 0
	for _, a := range acessos {
		if !a.Legivel || len(a.Colunas) == 0 || tentadas >= 3 {
			continue
		}
		col := colunaTextoLivre(a.Colunas)
		if col == "" {
			continue
		}
		tentadas++
		status, corpo, err := c.inserir(ctx, a.Tabela, map[string]any{col: marcaDeTeste(id)})
		if err != nil {
			continue
		}
		if status >= 200 && status < 300 {
			achado("crit", "supabase-insert-anonimo",
				"escrita anônima aceita em "+a.Tabela,
				fmt.Sprintf("POST em /rest/v1/%s com a chave pública gravou uma linha (HTTP %d). Não há "+
					"política de INSERT: qualquer visitante escreve na tabela. A linha gravada está "+
					"marcada com %q — remova-a ao encerrar o teste. Resposta: %s",
					a.Tabela, status, marcaDeTeste(id), clip(corpo, 200)),
				o.url+"/rest/v1/"+a.Tabela)
			continue
		}
		info("insert em %s recusado (%d) — há política de escrita", a.Tabela, status)
	}
	if tentadas == 0 {
		info("nenhuma tabela legível com coluna de texto onde testar escrita")
	}
}

func descobrirNoFrontEnd(ctx context.Context, o *opcoes) error {
	var conteudo string
	if strings.HasPrefix(o.fromJS, "http://") || strings.HasPrefix(o.fromJS, "https://") {
		tmp := novoCliente("", "", o.timeout, o.verbose)
		r, err := tmp.req(ctx, "GET", o.fromJS, nil, nil)
		if err != nil {
			return fmt.Errorf("baixando %s: %w", o.fromJS, err)
		}
		conteudo = r.Corpo
	} else {
		b, err := os.ReadFile(o.fromJS)
		if err != nil {
			return fmt.Errorf("lendo %s: %w", o.fromJS, err)
		}
		conteudo = string(b)
	}

	urls, chaves := extrairDoTexto(conteudo)
	info("no front-end: %d URL(s) de instância, %d chave(s)", len(urls), len(chaves))

	for _, k := range chaves {
		ch := lerChave(k)
		if ch.Papel == "service_role" || ch.Formato == "secret" {
			achado("crit", "supabase-service-role-no-front",
				"chave service_role publicada no front-end",
				"esta chave BYPASSA a Row Level Security e dá acesso administrativo ao banco. "+
					"Ela está num arquivo entregue a todo visitante: "+o.fromJS+
					". A rotação é a primeira ação; auditar o que foi feito com ela é a segunda.",
				o.fromJS)
		}
		if o.key == "" || ch.Papel == "service_role" {
			o.key = k
		}
	}
	if o.url == "" && len(urls) > 0 {
		o.url = urls[0]
		info("instância deduzida do front-end: %s", o.url)
	}
	if len(urls) > 0 || len(chaves) > 0 {
		achado("med", "supabase-exposto",
			"o front-end publica a instância Supabase e sua chave",
			fmt.Sprintf("URL(s): %s; chave(s): %d. Isso é o desenho da plataforma — a chave anon é "+
				"pública —, mas significa que a superfície de teste é o banco inteiro, mediada só pela RLS.",
				strings.Join(urls, " "), len(chaves)),
			firstNonEmpty(o.url, o.fromJS))
	}
	return nil
}

func nonce() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano()%1e6, 16)
	}
	return hex.EncodeToString(b)
}
