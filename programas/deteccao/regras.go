package main

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

var namespaceUUID = [16]byte{
	0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1,
	0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
}

func uuid5(nome string) string {
	h := sha1.New()
	h.Write(namespaceUUID[:])
	h.Write([]byte(nome))
	s := h.Sum(nil)[:16]
	s[6] = (s[6] & 0x0f) | 0x50
	s[8] = (s[8] & 0x3f) | 0x80
	e := hex.EncodeToString(s)
	return fmt.Sprintf("%s-%s-%s-%s-%s", e[0:8], e[8:12], e[12:16], e[16:20], e[20:32])
}

const (
	limiar404       = 100
	janela404       = "5m"
	limiarAuth      = 15
	janelaAuth      = "2m"
	limiarPortas    = 50
	janelaPortscan  = "1m"
	sidSuricataBase = 1700000
)

type RegraSigma struct {
	Nome    string
	Arquivo string
	YAML    string
}

func SigmaDeUA(uas []uaComFonte) RegraSigma {
	if len(uas) == 0 {
		return RegraSigma{}
	}
	nome := "Arsenal de pentest: User-Agent conhecido em log de servidor web"
	var b strings.Builder
	cab(&b, nome, "high",
		"Casa o User-Agent literal que as ferramentas deste arsenal enviam. Fidelidade alta e evasão trivial: "+
			"quem troca o UA passa. Use-a como confirmação de atividade conhecida, nunca como cobertura.")
	b.WriteString("logsource:\n  category: webserver\ndetection:\n  selection:\n    c-useragent|contains:\n")
	for _, u := range uas {
		b.WriteString("      - '" + escapar(u.ua) + "'\n")
	}
	b.WriteString("  condition: selection\nfields:\n  - c-ip\n  - c-useragent\n  - cs-uri-stem\n")
	b.WriteString("falsepositives:\n  - Teste autorizado em andamento (confirme a janela com quem contratou)\n")
	b.WriteString("level: high\n")
	b.WriteString("\n# de onde cada cadeia saiu, no fonte do arsenal:\n")
	for _, u := range uas {
		b.WriteString("#   " + u.ua + "  ←  " + u.fonte + "\n")
	}
	return RegraSigma{Nome: nome, Arquivo: "sigma/arsenal-user-agent.yml", YAML: b.String()}
}

func SigmaDeMarcas(marcas []marcaComFonte) RegraSigma {
	if len(marcas) == 0 {
		return RegraSigma{}
	}
	nome := "Injeção: payload de prova aritmética ou travessia em parâmetro"
	var b strings.Builder
	cab(&b, nome, "critical",
		"Cadeias que as sondas de injeção usam para PROVAR execução — a conta aritmética cujo resultado só "+
			"aparece se um shell ou um template a avaliou. Diferente da regra de User-Agent, esta não depende de "+
			"quem enviou: o payload é o mesmo em qualquer ferramenta que use o mesmo método de prova.")
	var literais, padroes, noCaminho []marcaComFonte
	for _, m := range marcas {
		switch {
		case m.valor == "":
			continue
		case m.onde == "caminho":
			noCaminho = append(noCaminho, m)
		case m.onde != "uri":
			continue
		case m.regex:
			padroes = append(padroes, m)
		default:
			literais = append(literais, m)
		}
	}
	b.WriteString("logsource:\n  category: webserver\ndetection:\n")
	var cond []string
	if len(literais) > 0 {
		b.WriteString("  literal_query:\n    cs-uri-query|contains:\n")
		for _, m := range literais {
			b.WriteString("      - '" + escapar(m.valor) + "'\n")
		}
		b.WriteString("  literal_caminho:\n    cs-uri-stem|contains:\n")
		for _, m := range literais {
			b.WriteString("      - '" + escapar(m.valor) + "'\n")
		}
		cond = append(cond, "literal_query", "literal_caminho")
	}
	if len(noCaminho) > 0 {
		b.WriteString("  caminho:\n    cs-uri-stem|contains:\n")
		for _, m := range noCaminho {
			b.WriteString("      - '" + escapar(m.valor) + "'\n")
		}
		cond = append(cond, "caminho")
	}
	if len(padroes) > 0 {
		b.WriteString("  padrao:\n    cs-uri-query|re:\n")
		for _, m := range padroes {
			b.WriteString("      - '" + escapar(m.valor) + "'\n")
		}
		cond = append(cond, "padrao")
	}
	if len(cond) == 0 {
		return RegraSigma{}
	}
	b.WriteString("  condition: " + strings.Join(cond, " or ") + "\n")
	b.WriteString("fields:\n  - c-ip\n  - cs-uri-query\n  - sc-status\n")
	b.WriteString("falsepositives:\n")
	b.WriteString("  - Travessia ('../') aparece em aplicação legítima que monta caminho no cliente; as contas aritméticas, não\n")
	b.WriteString("level: critical\n")
	b.WriteString("\n# cada cadeia, onde procurar e de onde ela saiu:\n")
	for _, m := range marcas {
		linha := "#   " + m.valor
		if m.valor == "" {
			linha = "#   (ausência de User-Agent)"
		}
		b.WriteString(linha + "  [" + m.onde + "]  ←  " + m.fonte + "\n")
		if m.nota != "" {
			b.WriteString("#     " + m.nota + "\n")
		}
	}
	return RegraSigma{Nome: nome, Arquivo: "sigma/injecao-payload-de-prova.yml", YAML: b.String()}
}

func SigmaDeFuzz(reqMedidas int, completou bool) RegraSigma {
	nome := "Varredura de conteúdo web: volume de 404 de uma origem só"
	var b strings.Builder
	medido := "a corrida que gerou este pacote não informou o volume"
	if reqMedidas > 0 {
		if completou {
			medido = fmt.Sprintf("as varreduras desta corrida terminaram e os dicionários somam %d entradas", reqMedidas)
		} else {
			medido = fmt.Sprintf("os dicionários desta corrida somam %d entradas, mas alguma varredura NÃO "+
				"terminou: esse número é o teto, não o que saiu na rede", reqMedidas)
		}
	}
	cab(&b, nome, "medium",
		"Volume de respostas 404 de um mesmo cliente em janela curta. Pega o fuzzer que trocou o "+
			"User-Agent, que é o que a regra de UA não pega. O limiar é um padrão defensável, não uma medição: "+
			medido+" — calibre com o seu baseline.")
	b.WriteString("logsource:\n  category: webserver\ndetection:\n  naoexiste:\n    sc-status: 404\n")
	b.WriteString(fmt.Sprintf("  timeframe: %s\n  condition: naoexiste | count() by c-ip > %d\n", janela404, limiar404))
	b.WriteString("fields:\n  - c-ip\n  - cs-uri-stem\n")
	b.WriteString("falsepositives:\n  - Rastreador de busca mal configurado\n  - Monitoração sintética apontada para rota removida\n")
	b.WriteString("level: medium\n")
	b.WriteString("\n# Esta regra usa a agregação do Sigma (`| count() by`). Backends antigos do\n")
	b.WriteString("# sigmac a suportam; parte dos conversores novos (pySigma) exige uma regra de\n")
	b.WriteString("# correlação. Se o seu pipeline recusar, converta o `naoexiste` sozinho e\n")
	b.WriteString("# aplique o limiar na própria consulta do SIEM.\n")
	return RegraSigma{Nome: nome, Arquivo: "sigma/fuzz-volume-404.yml", YAML: b.String()}
}

func SigmaDeBrute() RegraSigma {
	nome := "Brute force: falhas de autenticação em volume de uma origem"
	var b strings.Builder
	cab(&b, nome, "high",
		"Falhas de autenticação repetidas da mesma origem. Vale para qualquer ferramenta de brute force, "+
			"porque o rastro está no serviço autenticador e não no cliente.")
	b.WriteString("logsource:\n  category: authentication\ndetection:\n  falha:\n    status: 'failure'\n")
	b.WriteString(fmt.Sprintf("  timeframe: %s\n  condition: falha | count() by src_ip > %d\n", janelaAuth, limiarAuth))
	b.WriteString("fields:\n  - src_ip\n  - user\n  - service\n")
	b.WriteString("falsepositives:\n  - Conta de serviço com senha expirada em laço de reconexão\n  - Usuário após troca de senha\n")
	b.WriteString("level: high\n")
	b.WriteString("\n# O campo `status` é o do seu pipeline de autenticação: ajuste o nome antes de\n")
	b.WriteString("# carregar. Para sshd é `Failed password` na mensagem; para Windows, 4625.\n")
	return RegraSigma{Nome: nome, Arquivo: "sigma/brute-force-autenticacao.yml", YAML: b.String()}
}

func SigmaDeGit() RegraSigma {
	nome := "Diretório .git exposto: coleta por cliente externo"
	var b strings.Builder
	cab(&b, nome, "high",
		"Requisições sob /.git/ de cliente externo. Não há uso legítimo: um navegador nunca pede /.git/HEAD, "+
			"e o valor do que se extrai dali é o segredo versionado por acidente.")
	b.WriteString("logsource:\n  category: webserver\ndetection:\n  git:\n    cs-uri-stem|startswith:\n      - '/.git/'\n")
	b.WriteString("  condition: git\nfields:\n  - c-ip\n  - cs-uri-stem\n  - sc-status\n")
	b.WriteString("falsepositives:\n  - Nenhum conhecido em servidor de produção\n")
	b.WriteString("level: high\n")
	return RegraSigma{Nome: nome, Arquivo: "sigma/git-exposto.yml", YAML: b.String()}
}

func cab(b *strings.Builder, nome, nivel, descricao string) {
	b.WriteString("title: " + aspas(nome) + "\n")
	b.WriteString("id: " + uuid5(nome) + "\n")
	b.WriteString("status: experimental\n")
	b.WriteString("description: |\n")
	for _, l := range quebrar(descricao, 86) {
		b.WriteString("  " + l + "\n")
	}
	b.WriteString("author: ctfmotor/deteccao (gerado a partir da trilha da corrida)\n")
	b.WriteString("date: " + time.Now().Format("2006/01/02") + "\n")
	b.WriteString("tags:\n  - attack.reconnaissance\n")
	_ = nivel
}

func Suricata(uas []uaComFonte, marcas []marcaComFonte, temPortscan bool) string {
	var b strings.Builder
	b.WriteString("# Regras Suricata — arsenal de pentest autorizado\n")
	b.WriteString("# Geradas por programas/deteccao a partir da trilha de UMA corrida.\n#\n")
	b.WriteString("# SIDs na faixa " + fmt.Sprint(sidSuricataBase) + "+ (faixa local, ver sid-msg.map do seu sensor).\n")
	b.WriteString("# Eles são derivados do CONTEÚDO de cada regra: a mesma regra recebe sempre o\n")
	b.WriteString("# mesmo SID, para o histórico de alerta do sensor não se perder a cada entrega.\n#\n")
	b.WriteString("# `alert` e não `drop`: este pacote descreve atividade de teste autorizado, e\n")
	b.WriteString("# bloquear por padrão transformaria a entrega de um relatório em uma mudança de\n")
	b.WriteString("# política de rede que ninguém aprovou.\n\n")

	for _, u := range uas {
		sid := sidDe("ua:" + u.ua)
		b.WriteString(fmt.Sprintf(
			"alert http any any -> $HOME_NET any (msg:\"ARSENAL User-Agent %s\"; flow:established,to_server; "+
				"http.user_agent; content:\"%s\"; nocase; classtype:web-application-activity; "+
				"metadata:arsenal_fonte %s; sid:%d; rev:1;)\n",
			escaparSuricata(u.ua), escaparSuricata(u.ua), metadado(u.fonte), sid))
	}
	if len(uas) > 0 {
		b.WriteString("\n")
	}
	for _, m := range marcas {
		if m.valor == "" {
			continue
		}
		buf := "http.uri"
		if m.onde == "resposta" {
			buf = "http.response_body"
		}
		sid := sidDe("marca:" + m.onde + ":" + m.valor)
		casamento := fmt.Sprintf("%s; content:\"%s\"; nocase;", buf, escaparSuricata(m.valor))
		if m.regex {
			casamento = fmt.Sprintf("%s; pcre:\"/%s/i\";", buf, m.valor)
		}
		b.WriteString(fmt.Sprintf(
			"alert http any any -> $HOME_NET any (msg:\"ARSENAL payload de prova %s\"; flow:established,to_server; "+
				"%s classtype:web-application-attack; metadata:arsenal_fonte %s; sid:%d; rev:1;)\n",
			escaparSuricata(resumo(m.valor)), casamento, metadado(m.fonte), sid))
	}
	if temPortscan {
		b.WriteString("\n# Varredura de porta: o sinal é VOLUME, então a regra usa threshold.\n")
		b.WriteString(fmt.Sprintf(
			"alert tcp any any -> $HOME_NET any (msg:\"ARSENAL varredura de porta (mais de %d portas em %s)\"; "+
				"flags:S,12; threshold:type threshold, track by_src, count %d, seconds 60; "+
				"classtype:attempted-recon; sid:%d; rev:1;)\n",
			limiarPortas, janelaPortscan, limiarPortas, sidDe("portscan")))
	}
	return b.String()
}

func sidDe(chave string) int {
	h := sha1.Sum([]byte(chave))
	n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
	return sidSuricataBase + n%200000
}

func LayerATTACK(nome string, tecnicas []Tecnica, descricao string) map[string]any {
	por := map[string]Tecnica{}
	for _, t := range tecnicas {
		if ant, ok := por[t.ID]; ok {
			if ant.Confianca == Alta && t.Confianca != Alta {
				continue
			}
		}
		por[t.ID] = t
	}
	ids := make([]string, 0, len(por))
	for id := range por {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	itens := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		t := por[id]
		score := 100
		if t.Confianca != Alta {
			score = 50
		}
		itens = append(itens, map[string]any{
			"techniqueID": id,
			"score":       score,
			"comment":     t.Nome + " — " + t.Porque + " (confiança: " + t.Confianca + ")",
			"enabled":     true,
		})
	}
	return map[string]any{
		"name":        nome,
		"versions":    map[string]any{"attack": "14", "navigator": "4.9.0", "layer": "4.5"},
		"domain":      "enterprise-attack",
		"description": descricao,
		"techniques":  itens,
		"gradient": map[string]any{
			"colors":   []string{"#ffe766", "#ff6666"},
			"minValue": 0, "maxValue": 100,
		},
		"legendItems": []map[string]any{
			{"label": "mapeamento de alta confiança", "color": "#ff6666"},
			{"label": "mapeamento a revisar", "color": "#ffe766"},
		},
		"showTacticRowBackground": true,
		"sorting":                 0,
	}
}

type uaComFonte struct{ ua, fonte string }

type marcaComFonte struct {
	valor, onde, fonte, nota string
	regex                    bool
}

func metadado(s string) string {
	r := strings.NewReplacer(",", " ", ";", " ", `"`, "")
	return strings.Join(strings.Fields(r.Replace(s)), " ")
}

func escaparSuricata(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `;`, `\;`)
	return r.Replace(s)
}

func escapar(s string) string { return strings.ReplaceAll(s, "'", "''") }

func aspas(s string) string { return "'" + escapar(s) + "'" }

func resumo(s string) string {
	if len(s) <= 24 {
		return s
	}
	return s[:24] + "..."
}

func quebrar(s string, n int) []string {
	palavras := strings.Fields(s)
	var linhas []string
	atual := ""
	for _, p := range palavras {
		if atual != "" && len(atual)+1+len(p) > n {
			linhas = append(linhas, atual)
			atual = p
			continue
		}
		if atual == "" {
			atual = p
		} else {
			atual += " " + p
		}
	}
	if atual != "" {
		linhas = append(linhas, atual)
	}
	return linhas
}
