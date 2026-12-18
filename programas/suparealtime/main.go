package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

const version = "1.1"

type evento struct {
	Nivel string `json:"nivel"`
	Tipo  string `json:"tipo"`
	Msg   string `json:"msg"`
	Extra any    `json:"extra,omitempty"`
}

var jsonOut bool

func emit(nivel, tipo, msg string, extra any) {
	if jsonOut {
		b, _ := json.Marshal(evento{nivel, tipo, msg, extra})
		fmt.Println(string(b))
		return
	}
	fmt.Printf("[%s] %s\n", strings.ToUpper(nivel), msg)
	if extra != nil {
		b, _ := json.MarshalIndent(extra, "       ", "  ")
		fmt.Printf("       %s\n", string(b))
	}
}

type phxMsg struct {
	Topic   string          `json:"topic"`
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
	Ref     string          `json:"ref"`
}

func usage() {
	fmt.Fprintf(os.Stderr, `suparealtime %s — auditoria do canal Realtime de uma instância Supabase

Mede se o Realtime respeita a Row Level Security e o que mais trafega no mesmo
socket: postgres_changes, broadcast, presence e canal privado. Com RLS correta,
um assinante que não pode LER a linha também não pode RECEBER o evento dela.
Quando recebe, o vazamento é contínuo e invisível no PostgREST.

USO
  suparealtime -u <https://ref.supabase.co> -k <chave> [opções]

ALVO
  -u, -url <url>      instância Supabase (https://<ref>.supabase.co)
  -k, -key <chave>    chave anon/publishable (eyJ... ou sb_publishable_...)
  -bearer <jwt>       token de sessão do ASSINANTE (o papel que se quer medir).
                      Sem ele, escuta como anon.

POSTGRES_CHANGES (replicação)
  -tabela <nome>      tabela a assinar em public                    (padrão: *)
  -evento <tipo>      INSERT | UPDATE | DELETE | *                  (padrão: *)
  -filtro <expr>      filtro PostgREST do lado do servidor (ex: id=eq.<uuid>)
  -pgc <json>         array cru de configs, para varrer vários schemas/tabelas
                      num único join. Ex:
                      '[{"schema":"auth","table":"users","event":"*"},
                        {"schema":"public","table":"messages","event":"*"}]'
                      Use -pgc none para entrar SEM assinar replicação
                      (canal só de broadcast/presence).

CANAL
  -topico <nome>      nome do tópico, sem o prefixo "realtime:".
                      Padrão: auditoria-<tabela>. Para entrar no canal de outra
                      pessoa, use o nome que o app usa (ex: messages-notify-<uuid>).
  -topicos <a,b,c>    varre vários tópicos na MESMA conexão, um phx_join por
                      tópico, espaçados por -intervalo. Serve para descobrir se
                      algum gatilho do banco (realtime.broadcast_changes) empurra
                      linha para algum tópico adivinhável.
  -intervalo <ms>     espaço entre joins do -topicos            (padrão: 1000)
  -privado            entra com private:true — exige Realtime Authorization
                      (políticas RLS em realtime.messages). Se o join passa sem
                      política, a autorização não está configurada.

BROADCAST
  -bc-evento <nome>   envia um broadcast com este nome de evento após o join
  -bc-payload <json>  corpo do broadcast                          (padrão: {})
  -bc-self            pede eco do próprio broadcast (config.broadcast.self)
  Todo broadcast recebido no tópico é impresso, venha de quem vier.

PRESENCE
  -track <json>       publica este objeto como o próprio estado de presence
                      após o join. O presence_state/presence_diff do canal é
                      sempre impresso — é ele que revela quem mais está online
                      e que metadados o app pendura em cada um.

FREIO (produção)
  -escuta <s>         segundos de escuta                            (padrão: 20)
                      heartbeat automático a cada 25s: sem ele o servidor
                      derruba o socket perto de 60s e a janela longa mente.
  Uma única conexão, sem reconexão automática e sem laço de join: escutar não
  gera carga, mas o teto de tempo evita sessão pendurada em alvo real.

SAÍDA
  -redigir            imprime só as CHAVES de cada linha recebida, nunca os
                      valores. Use sempre que o alvo tiver dado de terceiro.
  -json               NDJSON em stdout
  -v                  ecoa cada quadro do socket em stderr
  -h                  esta ajuda

COMO LER O RESULTADO
  join negado           o canal exige autorização — Realtime protegido
  join aceito, 0 evento  inconclusivo: pode não ter havido escrita na janela
  join aceito + evento de linha que o assinante NÃO lê por REST → RLS ignorada
                         no Realtime. É achado, e é contínuo.
  broadcast/presence de terceiro recebido em canal alheio → canal aberto: o
                         projeto não habilitou Realtime Authorization.

EXEMPLO — experimento controlado, sem tocar dado de terceiro
  # terminal 1: conta X (sem permissão de ler a linha) escuta
  suparealtime -u https://ref.supabase.co -k sb_publishable_... \
               -bearer $TOKEN_X -tabela preferences -evento UPDATE -redigir
  # terminal 2: conta A altera a PRÓPRIA linha
  curl -X PATCH ".../rest/v1/preferences?profile_id=eq.$A" ...
`, version)
}

func main() {
	var (
		rawURL  = flag.String("u", "", "")
		rawURL2 = flag.String("url", "", "")
		key     = flag.String("k", "", "")
		key2    = flag.String("key", "", "")
		bearer  = flag.String("bearer", "", "")
		tabela  = flag.String("tabela", "*", "")
		ev      = flag.String("evento", "*", "")
		filtro  = flag.String("filtro", "", "")
		pgcRaw  = flag.String("pgc", "", "")
		topico  = flag.String("topico", "", "")
		topicos = flag.String("topicos", "", "")
		intervJ = flag.Int("intervalo", 1000, "")
		privado = flag.Bool("privado", false, "")
		bcEv    = flag.String("bc-evento", "", "")
		bcPay   = flag.String("bc-payload", "{}", "")
		bcSelf  = flag.Bool("bc-self", false, "")
		track   = flag.String("track", "", "")
		escuta  = flag.Int("escuta", 20, "")
		redigir = flag.Bool("redigir", false, "")
		verbose = flag.Bool("v", false, "")
	)
	flag.BoolVar(&jsonOut, "json", false, "")
	flag.Usage = usage
	flag.Parse()

	target := firstNonEmpty(*rawURL, *rawURL2)
	apikey := firstNonEmpty(*key, *key2)
	if target == "" || apikey == "" {
		usage()
		os.Exit(2)
	}

	u, err := url.Parse(target)
	if err != nil {
		emit("erro", "alvo", "URL inválida: "+err.Error(), nil)
		os.Exit(1)
	}
	tok := *bearer
	if tok == "" {
		tok = apikey
	}
	papel := "authenticated (bearer informado)"
	if *bearer == "" {
		papel = "anon (só a chave pública)"
	}

	pgcList := []any{}
	semPGC := strings.EqualFold(*pgcRaw, "none") || strings.EqualFold(*pgcRaw, "nenhum")
	switch {
	case semPGC:
	case *pgcRaw != "":
		if err := json.Unmarshal([]byte(*pgcRaw), &pgcList); err != nil {
			emit("erro", "pgc", "-pgc não é um array JSON válido: "+err.Error(), nil)
			os.Exit(2)
		}
	default:
		pgc := map[string]any{"event": *ev, "schema": "public", "table": *tabela}
		if *filtro != "" {
			pgc["filter"] = *filtro
		}
		pgcList = append(pgcList, pgc)
	}

	ws := "wss://" + u.Host + "/realtime/v1/websocket?apikey=" + url.QueryEscape(apikey) + "&log_level=info&vsn=1.0.0"
	conn, err := wsDial(ws, 20*time.Second)
	if err != nil {
		emit("erro", "conexao", "não conectou ao Realtime: "+err.Error(), nil)
		os.Exit(1)
	}
	defer conn.close()
	emit("info", "conexao", "conectado ao Realtime de "+u.Host+" como "+papel, nil)

	nomes := []string{}
	if *topicos != "" {
		for _, n := range strings.Split(*topicos, ",") {
			if n = strings.TrimSpace(n); n != "" {
				nomes = append(nomes, n)
			}
		}
	} else {
		nome := *topico
		if nome == "" {
			nome = "auditoria-" + *tabela
		}
		nomes = append(nomes, nome)
	}
	topic := "realtime:" + nomes[0]

	mkjoin := func(nome string, ref int) []byte {
		cfg := map[string]any{
			"broadcast":        map[string]any{"self": *bcSelf, "ack": false},
			"presence":         map[string]any{"key": ""},
			"postgres_changes": pgcList,
			"private":          *privado,
		}
		j := map[string]any{
			"topic": "realtime:" + nome,
			"event": "phx_join",
			"ref":   fmt.Sprint(ref),
			"payload": map[string]any{
				"config":       cfg,
				"access_token": tok,
			},
		}
		b, _ := json.Marshal(j)
		return b
	}

	b := mkjoin(nomes[0], 1)
	emit("info", "join", "phx_join em "+topic+" (privado="+fmt.Sprint(*privado)+")", json.RawMessage(b))
	if err := conn.writeText(b); err != nil {
		emit("erro", "join", "falha ao enviar phx_join: "+err.Error(), nil)
		os.Exit(1)
	}
	if len(nomes) > 1 {
		go func() {
			for i, n := range nomes[1:] {
				time.Sleep(time.Duration(*intervJ) * time.Millisecond)
				emit("info", "join", "phx_join em realtime:"+n, nil)
				if err := conn.writeText(mkjoin(n, 100+i)); err != nil {
					return
				}
			}
		}()
	}

	parar := make(chan struct{})
	defer close(parar)
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-parar:
				return
			case <-t.C:
				n++
				hb, _ := json.Marshal(map[string]any{
					"topic": "phoenix", "event": "heartbeat",
					"payload": map[string]any{}, "ref": fmt.Sprintf("hb%d", n),
				})
				if err := conn.writeText(hb); err != nil {
					return
				}
			}
		}
	}()

	fim := time.Now().Add(time.Duration(*escuta) * time.Second)
	linhas := 0
	joinOK := false
	extras := 0
	enviado := false

	for time.Now().Before(fim) {
		conn.deadline(time.Until(fim) + 2*time.Second)
		raw, err := conn.readMessage()
		if err != nil {
			if strings.Contains(err.Error(), "timeout") || strings.Contains(err.Error(), "deadline") {
				break
			}
			emit("erro", "socket", err.Error(), nil)
			break
		}
		if *verbose {
			fmt.Fprintln(os.Stderr, "<- "+string(raw))
		}
		var m phxMsg
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		switch m.Event {
		case "phx_reply":
			var p struct {
				Status   string          `json:"status"`
				Response json.RawMessage `json:"response"`
			}
			json.Unmarshal(m.Payload, &p)
			if p.Status == "ok" {
				joinOK = true
				emit("med", "join", "canal ACEITO: "+m.Topic,
					map[string]any{"topico": m.Topic, "papel": papel, "resposta": json.RawMessage(p.Response)})
				if !enviado {
					enviado = true
					if *track != "" {
						var obj any
						if json.Unmarshal([]byte(*track), &obj) != nil {
							obj = *track
						}
						msg, _ := json.Marshal(map[string]any{
							"topic": topic, "event": "presence", "ref": "2",
							"payload": map[string]any{"type": "presence", "event": "track", "payload": obj},
						})
						conn.writeText(msg)
						emit("info", "presence", "presence track enviado", json.RawMessage(msg))
					}
					if *bcEv != "" {
						var obj any
						if json.Unmarshal([]byte(*bcPay), &obj) != nil {
							obj = *bcPay
						}
						msg, _ := json.Marshal(map[string]any{
							"topic": topic, "event": "broadcast", "ref": "3",
							"payload": map[string]any{"type": "broadcast", "event": *bcEv, "payload": obj},
						})
						conn.writeText(msg)
						emit("info", "broadcast", "broadcast enviado no tópico "+topic, json.RawMessage(msg))
					}
				}
			} else if p.Status == "error" {
				emit("info", "join", "canal NEGADO — o Realtime aplicou autorização", map[string]any{"resposta": string(p.Response)})
			}
		case "phx_error", "phx_close":
			emit("info", m.Event, "servidor encerrou o canal "+m.Topic, json.RawMessage(m.Payload))
		case "system":
			emit("info", "system", strings.TrimSpace(string(m.Payload)), nil)
		case "presence_state", "presence_diff":
			extras++
			emit("med", m.Event, "estado de presence recebido no tópico "+m.Topic,
				map[string]any{"papel": papel, "payload": json.RawMessage(m.Payload)})
		case "broadcast":
			extras++
			emit("med", "broadcast", "broadcast RECEBIDO no tópico "+m.Topic,
				map[string]any{"papel": papel, "payload": json.RawMessage(m.Payload)})
		case "postgres_changes":
			linhas++
			var p struct {
				Data struct {
					Type   string         `json:"type"`
					Table  string         `json:"table"`
					Schema string         `json:"schema"`
					Record map[string]any `json:"record"`
					Old    map[string]any `json:"old_record"`
				} `json:"data"`
			}
			json.Unmarshal(m.Payload, &p)
			rec := p.Data.Record
			if len(rec) == 0 {
				rec = p.Data.Old
			}
			var mostra any
			if *redigir {
				ks := make([]string, 0, len(rec))
				for k := range rec {
					ks = append(ks, k)
				}
				mostra = map[string]any{"colunas_recebidas": ks, "valores": "<REDIGIDO>"}
			} else {
				mostra = rec
			}
			emit("med", "entrega", fmt.Sprintf("evento %s em %s.%s ENTREGUE a este assinante", p.Data.Type, p.Data.Schema, p.Data.Table),
				map[string]any{"papel": papel, "linha": mostra})
		default:
			extras++
			emit("info", m.Event, "quadro "+m.Event+" no tópico "+m.Topic, json.RawMessage(m.Payload))
		}
	}

	switch {
	case !joinOK:
		emit("info", "veredito", "assinatura não foi aceita — Realtime autorizado corretamente para este papel", nil)
	case linhas == 0 && extras == 0:
		emit("low", "veredito", "join ACEITO, nenhum evento na janela de "+fmt.Sprint(*escuta)+"s — inconclusivo: repita provocando uma escrita/emissão controlada", nil)
	default:
		emit("med", "veredito", fmt.Sprintf("join ACEITO; %d linha(s) de replicação e %d quadro(s) de broadcast/presence entregues a este papel. CONCLUA: se o mesmo papel NÃO lê esse dado por REST, o Realtime não está aplicando autorização", linhas, extras), nil)
	}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
