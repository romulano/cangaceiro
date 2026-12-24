package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	toolName     = "authzprobe"
	agentePadrao = "authzprobe"
)

const marcador = "FUZZ"

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type opcoes struct {
	url      string
	metodo   string
	corpo    string
	comum    listaFlag
	como     listaFlag
	dono     listaFlag
	seu      string
	ids      string
	wordlist string
	threads  int
	rate     float64
	timeout  time.Duration
	maxCorpo int64

	emitir       string
	emitirMetodo string
	emitirCorpo  string
	campo        string
	guardar      string
	quantos      int
	apos         string
	marca        string
}

func uso() {
	fmt.Fprint(os.Stderr, `authzprobe — IDOR/BOLA e acesso sem autenticação

Não há payload aqui. O método é: a MESMA requisição, com identidade diferente,
comparada contra um controle.

USO
  # A) um recurso, várias identidades
  authzprobe -u https://api.alvo.lab/nota/1043 \
             -dono "Authorization: Bearer TOKEN_DE_QUEM_E_DONO" \
             -como "Authorization: Bearer TOKEN_DE_OUTRO_USUARIO"

  # B) enumerar identificadores com a identidade de outro usuário
  authzprobe -u "https://api.alvo.lab/nota/FUZZ" -ids 1000-1100 \
             -como "Authorization: Bearer TOKEN_B" -seu 1007

  # C) recurso aberto por token de uso único: um token novo por requisição
  authzprobe -u "https://api.alvo.lab/org/7/export?access_token={TOKEN}" \
             -emitir https://api.alvo.lab/org/7/nonce -campo jti_uuid \
             -dono "Authorization: Bearer A" -como "Authorization: Bearer B"

  # D) o token sobrevive à revogação? Duas fases, com a revogação no meio
  authzprobe -u "...{TOKEN}" -emitir ... -campo jti_uuid -guardar tokens.json \
             -como "Authorization: Bearer MEMBRO" -dono "Authorization: Bearer DONO"
  #    (tire o acesso do MEMBRO e crie um dado novo)
  #    o MESMO comando, trocando -guardar por -apos-revogacao e somando -marca
  authzprobe -u "...{TOKEN}" -emitir ... -apos-revogacao tokens.json \
             -como "Authorization: Bearer MEMBRO" -dono "Authorization: Bearer DONO" \
             -marca "texto do dado novo"

OPÇÕES
  -u        URL. Com FUZZ no caminho, na query ou no corpo, entra o modo B.
  -m        método (padrão GET)            -d  corpo (aceita FUZZ)
  -H        header comum a TODAS as identidades (repetível)
  -como     header da identidade SOB TESTE (repetível). Sem ele: anônimo.
  -dono     header da identidade DONA do recurso (repetível) — o modo A precisa
  -seu      o identificador que pertence de fato a -como. No modo B ele é o
            CONTROLE POSITIVO: é assim que se sabe como um "sim" se parece.
  -ids      faixa de identificadores, "1000-1100"
  -w        arquivo com um identificador por linha
  -t        simultâneas (padrão 6)         -timeout  por requisição (padrão 12s)
  -rate     teto de requisições por segundo (0 = sem teto)
  -json     NDJSON em stdout (ver ../EVENTOS.md)

TOKEN DE USO ÚNICO (modos C e D)
  -emitir          URL que emite o token; {TOKEN} em -u, -d ou -H recebe o valor
  -emitir-m        método da emissão (padrão POST)     -emitir-d  corpo da emissão
  -campo           campo do JSON com o token (ex.: data.jti_uuid). Sem ele, só
                   funciona se a resposta tiver um único texto
  -guardar         fase 1: emite e guarda tokens SEM usar, neste arquivo novo
  -n               quantos guardar (padrão 3, máximo 20)
  -apos-revogacao  fase 2: usa os tokens guardados, depois da revogação
  -marca           texto de um dado criado DEPOIS da revogação

O QUE SAI
  idor-confirmada          outra identidade leu o recurso de um terceiro
  acesso-sem-autenticacao  o recurso autenticado responde sem credencial nenhuma
  id-enumeravel            a resposta distingue identificador que existe do que
                           não existe (não é IDOR: é a metade do caminho)
  token-ao-portador        o token sozinho abre o recurso, sem sessão
  autorizacao-obsoleta     token emitido antes da revogação ainda dá acesso
`)
}

func parse(args []string) opcoes {
	var o opcoes
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	fs.StringVar(&o.url, "u", "", "")
	fs.StringVar(&o.metodo, "m", "GET", "")
	fs.StringVar(&o.corpo, "d", "", "")
	fs.Var(&o.comum, "H", "")
	fs.Var(&o.como, "como", "")
	fs.Var(&o.dono, "dono", "")
	fs.StringVar(&o.seu, "seu", "", "")
	fs.StringVar(&o.ids, "ids", "", "")
	fs.StringVar(&o.wordlist, "w", "", "")
	fs.IntVar(&o.threads, "t", 6, "")
	fs.Float64Var(&o.rate, "rate", 0, "")
	fs.DurationVar(&o.timeout, "timeout", 12*time.Second, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.Int64Var(&o.maxCorpo, "maxcorpo", 512*1024, "")
	fs.StringVar(&o.emitir, "emitir", "", "")
	fs.StringVar(&o.emitirMetodo, "emitir-m", "POST", "")
	fs.StringVar(&o.emitirCorpo, "emitir-d", "", "")
	fs.StringVar(&o.campo, "campo", "", "")
	fs.StringVar(&o.guardar, "guardar", "", "")
	fs.IntVar(&o.quantos, "n", 3, "")
	fs.StringVar(&o.apos, "apos-revogacao", "", "")
	fs.StringVar(&o.marca, "marca", "", "")

	if err := fs.Parse(args); err != nil {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: %v\n", toolName, err)
		os.Exit(2)
	}
	if msg := conferirToken(o); msg != "" {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: %s\n", toolName, msg)
		os.Exit(2)
	}
	if o.url == "" {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: falta -u\n", toolName)
		os.Exit(2)
	}
	temFuzz := strings.Contains(o.url, marcador) || strings.Contains(o.corpo, marcador)
	temLista := o.ids != "" || o.wordlist != ""
	if temFuzz != temLista {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: FUZZ e -ids/-w andam juntos — %s\n", toolName,
			map[bool]string{
				true:  "há FUZZ na requisição mas nenhuma lista de identificadores",
				false: "há lista de identificadores mas nenhum FUZZ na requisição",
			}[temFuzz])
		os.Exit(2)
	}
	if !soLeitura(o.metodo) {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: -m %s não é aceito. Esta ferramenta só lê "+
			"(GET, HEAD, OPTIONS, POST). Métodos que escrevem, à mão.\n", toolName, o.metodo)
		os.Exit(2)
	}
	if o.threads < 1 {
		o.threads = 1
	}
	return o
}

func soLeitura(metodo string) bool {
	switch strings.ToUpper(metodo) {
	case "GET", "HEAD", "OPTIONS", "POST":
		return true
	}
	return false
}

// conferirToken valida a combinação das opções dos modos C e D.
func conferirToken(o opcoes) string {
	switch {
	case o.apos != "" && o.guardar != "":
		return "-guardar é a fase 1 e -apos-revogacao é a fase 2: use uma de cada vez"
	case o.apos != "" && (o.url == "" || o.emitir == ""):
		return "-apos-revogacao precisa de -u e -emitir iguais aos da fase 1: o alvo tem de estar na linha de " +
			"comando, onde o portão de escopo o vê"
	case o.marca != "" && o.apos == "":
		return "-marca só vale com -apos-revogacao"
	case (o.emitir != "") != usaToken(o):
		return "-emitir e {TOKEN} andam juntos: a URL que emite o token e o lugar onde ele entra (-u, -d ou -H)"
	case o.guardar != "" && o.emitir == "":
		return "-guardar precisa de -emitir e de {TOKEN} na requisição"
	case o.emitir != "" && strings.Contains(o.url+o.corpo, marcador):
		return "FUZZ não combina com -emitir: teste um recurso por vez"
	case o.emitir != "" && !soLeitura(o.emitirMetodo):
		return "-emitir-m aceita só GET, HEAD, OPTIONS e POST"
	case o.guardar != "" && (o.quantos < 1 || o.quantos > maxGuardados):
		return fmt.Sprintf("-n vai de 1 a %d", maxGuardados)
	}
	return ""
}

func diga(format string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(format+"\n", a...)
}

func main() {
	o := parse(os.Args[1:])
	inicio := time.Now()
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	ctx, cancelar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelar()
	cliente := &http.Client{
		Timeout:       o.timeout,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	lim := novoLimitador(o.rate)

	var err error
	switch {
	case o.apos != "":
		err = usarGuardados(ctx, cliente, o, lim)
	case o.guardar != "":
		err = guardarTokens(ctx, cliente, o, lim)
	case o.emitir != "":
		err = trocarIdentidadeComToken(ctx, cliente, o, lim)
	case strings.Contains(o.url, marcador) || strings.Contains(o.corpo, marcador):
		err = enumerar(ctx, cliente, o, lim)
	default:
		err = trocarIdentidade(ctx, cliente, o, lim)
	}
	if err != nil {
		die(inicio, err)
	}

	freadas, _ := lim.resumo()
	extra := evt{}
	if freadas > 0 {
		extra["rate_limited"] = freadas
		diga("Atenção: o alvo devolveu %d resposta(s) 429/503; resposta freada não vale como recusa.", freadas)
	}
	fim(inicio, ctx.Err() == nil,
		map[bool]string{true: "", false: "interrompido por sinal"}[ctx.Err() == nil], extra)
}

func trocarIdentidade(ctx context.Context, c *http.Client, o opcoes, lim *limitador) error {
	if len(o.dono) == 0 {
		return fmt.Errorf("o modo de troca de identidade precisa de -dono: sem saber como é a " +
			"resposta de quem TEM acesso, não há com o que comparar")
	}
	dono, ok := pedir(ctx, c, o, o.url, o.corpo, o.dono, lim)
	if !ok {
		return fmt.Errorf("o alvo não respondeu à requisição do -dono")
	}
	anon, ok := pedir(ctx, c, o, o.url, o.corpo, nil, lim)
	if !ok {
		return fmt.Errorf("o alvo não respondeu à requisição anônima")
	}
	diga("dono     : %s", dono)
	diga("anônimo  : %s", anon)

	if dono.igual(anon) {
		diga("")
		diga("PARANDO: o recurso responde IGUAL para o dono e para quem não manda credencial.")
		diga("Ele é público — não há controle de acesso aqui para estar quebrado.")
		emit("log", evt{"msg": "oráculo inconclusivo: " + o.url + " responde igual com e sem credencial"})
		return nil
	}

	// O "sim" do dono pode ter GASTADO o recurso (token de uso único). Aí as outras
	// identidades são recusadas por isso, e a recusa não prova controle de acesso.
	if aceitou(dono) && !aceitou(anon) {
		denovo, ok := pedir(ctx, c, o, o.url, o.corpo, o.dono, lim)
		if !ok {
			return fmt.Errorf("o alvo não respondeu à repetição do -dono")
		}
		if !denovo.igual(dono) {
			diga("dono, 2ª  : %s", denovo)
			diga("")
			diga("PARANDO: a MESMA requisição do dono mudou de resposta na segunda vez. O recurso parece")
			diga("de uso único: o primeiro acesso o gastou, e a recusa às outras identidades não prova nada.")
			diga("Se a requisição leva um token, use -emitir e {TOKEN} para um token novo por identidade.")
			emit("log", evt{"msg": "oráculo inconclusivo: " + o.url + " muda de resposta ao repetir com o dono (uso único?)"})
			return nil
		}
	}

	achou := 0
	if len(o.como) > 0 {
		outro, ok := pedir(ctx, c, o, o.url, o.corpo, o.como, lim)
		if !ok {
			return fmt.Errorf("o alvo não respondeu à requisição do -como")
		}
		diga("outro    : %s", outro)
		if outro.igual(dono) {
			achou++
			forca := "tamanho e status iguais"
			if outro.soma == dono.soma {
				forca = "corpo BYTE A BYTE idêntico"
			}
			relatar(o, "idor-confirmada", "high",
				"IDOR: outra identidade leu o recurso de um terceiro",
				fmt.Sprintf("a identidade de -como recebeu %s, igual à do dono (%s) — %s —, enquanto "+
					"a requisição anônima recebe %s. O recurso é identificado só pelo que vem na "+
					"URL/corpo: quem está autenticado como qualquer usuário lê o de qualquer outro.",
					outro, dono, forca, anon), o.url)
		} else {
			diga("  → a identidade de -como NÃO leu o recurso (%s ≠ %s). Controle de acesso funcionando "+
				"neste recurso.", outro, dono)
		}
	} else {
		diga("(sem -como: só a comparação dono × anônimo)")
	}

	if !anon.igual(dono) && anon.status >= 200 && anon.status < 300 && anon.tam > 0 &&
		anon.tam >= dono.tam/2 {
		achou++
		relatar(o, "acesso-sem-autenticacao", "crit",
			"recurso autenticado responde sem credencial",
			fmt.Sprintf("sem cabeçalho de sessão nenhum o alvo devolveu %s, com corpo do mesmo porte "+
				"do que o dono recebe (%s). Confira o conteúdo à mão antes de reportar: um 200 anônimo "+
				"pode ser uma página de login com o mesmo tamanho.", anon, dono), o.url)
	}

	if achou == 0 {
		diga("")
		diga("nada confirmado neste recurso. Isso NÃO diz nada sobre os outros: controle de acesso " +
			"se quebra por endpoint, e um /api/nota/1043 protegido convive com um /api/nota/1043/pdf aberto.")
	}
	return nil
}

func enumerar(ctx context.Context, c *http.Client, o opcoes, lim *limitador) error {
	ids, err := lerIDs(o)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("nenhum identificador para testar")
	}

	inexistente := "999" + strconv.FormatInt(time.Now().UnixNano()%100000000, 10)
	base, ok := pedir(ctx, c, o, trocar(o.url, inexistente), trocar(o.corpo, inexistente), o.como, lim)
	if !ok {
		return fmt.Errorf("o alvo não respondeu à medição da base")
	}
	diga("base (id inexistente): %s", base)

	var controle resposta
	temControle := false
	if o.seu != "" {
		controle, ok = pedir(ctx, c, o, trocar(o.url, o.seu), trocar(o.corpo, o.seu), o.como, lim)
		if !ok {
			return fmt.Errorf("o alvo não respondeu à medição do controle (-seu %s)", o.seu)
		}
		temControle = true
		diga("controle (-seu %s)    : %s", o.seu, controle)
		if controle.igual(base) {
			diga("")
			diga("PARANDO: o identificador de -seu responde IGUAL a um inexistente.")
			diga("Ou o -seu está errado, ou a identidade de -como não tem acesso nem ao próprio recurso —")
			diga("de um jeito ou de outro, não há como reconhecer um \"sim\" nesta varredura.")
			emit("log", evt{"msg": "oráculo inconclusivo: o controle -seu responde igual a um id inexistente"})
			return nil
		}
	} else {
		diga("(sem -seu: sem controle positivo, os acertos saem como CANDIDATA)")
	}
	diga("")

	tipo := make(chan achado, 16)
	var wg sync.WaitGroup
	vagas := make(chan struct{}, o.threads)
	go func() {
		for _, id := range ids {
			if ctx.Err() != nil {
				break
			}
			if id == o.seu {
				continue
			}
			wg.Add(1)
			vagas <- struct{}{}
			go func(id string) {
				defer wg.Done()
				defer func() { <-vagas }()
				r, ok := pedir(ctx, c, o, trocar(o.url, id), trocar(o.corpo, id), o.como, lim)
				if !ok || r.igual(base) {
					return
				}
				r.corpo = nil // a lista pode ter 100 mil ids; só a medida interessa
				a := achado{ID: id, R: r}
				switch {
				case temControle && r.soma == controle.soma:
					a.Tipo, a.Sev = "idor-candidata", "med"
					a.Nota = "corpo idêntico ao do próprio recurso de -como — provavelmente template genérico, não dado de terceiro"
				case temControle && r.igual(controle):
					a.Tipo, a.Sev = "idor-confirmada", "high"
				case r.status >= 200 && r.status < 300:
					a.Tipo, a.Sev = "idor-candidata", "med"
				default:
					a.Tipo, a.Sev = "id-enumeravel", "low"
				}
				tipo <- a
			}(id)
		}
		wg.Wait()
		close(tipo)
	}()

	var conf, cand, enum []achado
	for a := range tipo {
		switch a.Tipo {
		case "idor-confirmada":
			conf = append(conf, a)
		case "idor-candidata":
			cand = append(cand, a)
		default:
			enum = append(enum, a)
		}
	}

	for _, a := range conf {
		diga("IDOR CONFIRMADO: id %s → %s (igual ao controle -seu %s)", a.ID, a.R, o.seu)
		relatar(o, "idor-confirmada", "high",
			"IDOR: identificador "+a.ID+" acessível por outra identidade",
			fmt.Sprintf("com a credencial de -como, o identificador %s devolveu %s — a mesma forma da "+
				"resposta do recurso que pertence a essa identidade (-seu %s, %s), e diferente de um "+
				"identificador inexistente (%s). O objeto é escolhido só pelo que vem na requisição.",
				a.ID, a.R, o.seu, controle, base), urlDoID(o, a.ID))
	}
	for _, a := range cand {
		motivo := "2xx, mas sem controle positivo para comparar"
		if a.Nota != "" {
			motivo = a.Nota
		}
		diga("IDOR CANDIDATA : id %s → %s (%s)", a.ID, a.R, motivo)
		relatar(o, "idor-candidata", "med",
			"IDOR candidata no identificador "+a.ID,
			fmt.Sprintf("o identificador %s devolveu %s, diferente de um inexistente (%s). %s. "+
				"Isto mostra que o identificador EXISTE e responde, não que o conteúdo de outro "+
				"usuário voltou — confira o corpo à mão antes de reportar.",
				a.ID, a.R, base, motivo), urlDoID(o, a.ID))
	}
	if len(enum) > 0 {
		diga("")
		diga("%d identificador(es) distinguível(is) por resposta não-2xx (403 × 404): %s",
			len(enum), amostra(enum, 12))
		relatar(o, "id-enumeravel", "low",
			"identificadores enumeráveis pela resposta",
			fmt.Sprintf("%d identificador(es) respondem diferente de um inexistente sem devolver 2xx "+
				"(tipicamente 403 contra 404). Não é IDOR: é a metade do caminho — o alvo confirma "+
				"QUAIS objetos existem antes de negar o acesso. Amostra: %s",
				len(enum), amostra(enum, 20)), o.url)
	}
	if len(conf)+len(cand)+len(enum) == 0 {
		diga("nada: todos os %d identificadores responderam como um inexistente.", len(ids))
		diga("Isso NÃO quer dizer que a aplicação é segura — quer dizer que ESTES ids, com ESTA " +
			"credencial, não voltaram diferente.")
	}
	return nil
}

type achado struct {
	ID   string
	R    resposta
	Tipo string
	Sev  string
	Nota string
}

func amostra(as []achado, n int) string {
	var s []string
	for i, a := range as {
		if i >= n {
			s = append(s, fmt.Sprintf("… (+%d)", len(as)-n))
			break
		}
		s = append(s, a.ID)
	}
	return strings.Join(s, ", ")
}

func trocar(s, id string) string { return strings.ReplaceAll(s, marcador, id) }

func urlDoID(o opcoes, id string) string { return trocar(o.url, id) }

func lerIDs(o opcoes) ([]string, error) {
	var out []string
	if o.ids != "" {
		a, b, ok := strings.Cut(o.ids, "-")
		if !ok {
			return nil, fmt.Errorf("-ids espera uma faixa como 1000-1100, veio %q", o.ids)
		}
		ini, err1 := strconv.Atoi(strings.TrimSpace(a))
		fimN, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || fimN < ini {
			return nil, fmt.Errorf("faixa inválida: %q", o.ids)
		}
		if fimN-ini > 100000 {
			return nil, fmt.Errorf("faixa de %d identificadores é grande demais para uma "+
				"varredura de controle de acesso — reduza, ou use -w", fimN-ini)
		}
		for i := ini; i <= fimN; i++ {
			out = append(out, strconv.Itoa(i))
		}
	}
	if o.wordlist != "" {
		f, err := os.Open(o.wordlist)
		if err != nil {
			return nil, fmt.Errorf("lista %s: %v", o.wordlist, err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" && !strings.HasPrefix(s, "#") {
				out = append(out, s)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("lista %s: %v", o.wordlist, err)
		}
	}
	return out, nil
}

type resposta struct {
	status int
	tam    int
	soma   string
	corpo  []byte
}

func (r resposta) String() string { return fmt.Sprintf("%d (%d bytes)", r.status, r.tam) }

func (r resposta) igual(outra resposta) bool {
	if r.status != outra.status {
		return false
	}
	d := r.tam - outra.tam
	if d < 0 {
		d = -d
	}
	margem := outra.tam / 20
	if margem < 32 {
		margem = 32
	}
	return d <= margem
}

func pedir(ctx context.Context, c *http.Client, o opcoes, alvo, corpo string, ident []string, lim *limitador) (resposta, bool) {
	var corpoR io.Reader
	if corpo != "" {
		corpoR = strings.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(o.metodo), alvo, corpoR)
	if err != nil {
		return resposta{}, false
	}
	req.Header.Set("User-Agent", agentePadrao)
	for _, h := range append(append([]string{}, o.comum...), ident...) {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	if corpo != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if lim.esperar(ctx) != nil {
		return resposta{}, false
	}
	resp, err := c.Do(req)
	if err != nil {
		return resposta{}, false
	}
	defer resp.Body.Close()
	lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))
	return resposta{status: resp.StatusCode, tam: len(b), corpo: b,
		soma: fmt.Sprintf("%x", sha256.Sum256(b))[:16]}, true
}

func relatar(o opcoes, ftype, sev, titulo, detalhe, url string) {
	emit("finding", evt{
		"ftype": ftype, "sev": sev, "title": titulo, "detail": detalhe, "url": url,
		"cmds": []string{comandoDeRepro(o)},
	})
}

func comandoDeRepro(o opcoes) string {
	var b strings.Builder
	b.WriteString(toolName + " -u " + citar(o.url))
	if strings.ToUpper(o.metodo) != "GET" {
		b.WriteString(" -m " + o.metodo)
	}
	if o.corpo != "" {
		b.WriteString(" -d " + citar(o.corpo))
	}
	for _, h := range o.dono {
		b.WriteString(" -dono " + citar(h))
	}
	for _, h := range o.como {
		b.WriteString(" -como " + citar(h))
	}
	if o.emitir != "" {
		b.WriteString(" -emitir " + citar(o.emitir) + " -emitir-m " + citar(o.emitirMetodo))
		if o.emitirCorpo != "" {
			b.WriteString(" -emitir-d " + citar(o.emitirCorpo))
		}
		if o.campo != "" {
			b.WriteString(" -campo " + citar(o.campo))
		}
	}
	if o.apos != "" {
		b.WriteString(" -apos-revogacao " + citar(o.apos))
	}
	if o.marca != "" {
		b.WriteString(" -marca " + citar(o.marca))
	}
	if o.seu != "" {
		b.WriteString(" -seu " + citar(o.seu))
	}
	if o.ids != "" {
		b.WriteString(" -ids " + citar(o.ids))
	}
	return b.String()
}

func citar(s string) string {
	if s == "" || strings.ContainsAny(s, " \t'\"|;&$`()<>*?[]{}") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func die(inicio time.Time, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", toolName, err)
	fim(inicio, false, err.Error(), nil)
	os.Exit(1)
}

func fim(inicio time.Time, ok bool, errMsg string, extra evt) {
	e := evt{"ok": ok, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()}
	for k, v := range extra {
		e[k] = v
	}
	if errMsg != "" {
		e["err"] = errMsg
	}
	emit("end", e)
	if jsonW != nil {
		jsonW.Flush()
	}
}
