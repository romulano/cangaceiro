package main

import (
	"fmt"
	"regexp"
	"strings"
)

type FaltaFerramenta struct {
	Nome string `json:"nome"`

	Porque string `json:"porque"`

	Faz string `json:"faz"`

	Alvo  string `json:"alvo"`
	Porta int    `json:"porta"`
}

var nomeDeFerramentaValido = regexp.MustCompile(`^[a-z][a-z0-9-]{2,29}$`)

const maxFaltasPorConsulta = 1

func (a *Analista) faltasValidas(in []FaltaFerramenta) []FaltaFerramenta {
	existentes := map[string]bool{}
	for _, f := range a.ferramentas() {
		existentes[strings.ToLower(f)] = true
	}
	var out []FaltaFerramenta
	for _, f := range in {
		f.Nome = strings.ToLower(strings.TrimSpace(f.Nome))
		f.Porque = strings.TrimSpace(f.Porque)
		f.Faz = strings.TrimSpace(f.Faz)
		f.Alvo = strings.TrimSpace(f.Alvo)
		switch {
		case !nomeDeFerramentaValido.MatchString(f.Nome):
			a.saida.Recusa("(falta)", nil, fmt.Sprintf(
				"nome %q fora do padrão do arsenal (minúsculo, 3 a 30, letras/dígitos/hífen)", f.Nome))
			continue
		case existentes[f.Nome]:
			a.saida.Recusa("(falta)", nil, fmt.Sprintf(
				"%q já existe em programas/ — isto não é lacuna; use a ferramenta em `acoes`", f.Nome))
			continue
		case !campoMedido(f.Porque):
			a.saida.Recusa("(falta)", nil, "pedido de ferramenta sem o fato que o motiva")
			continue
		case !campoMedido(f.Faz):
			a.saida.Recusa("(falta)", nil,
				"pedido de ferramenta sem dizer o que ela faz — sem requisito não há o que fabricar")
			continue
		case f.Porta <= 0 || f.Porta > 65535:
			a.saida.Recusa("(falta)", nil, fmt.Sprintf(
				"pedido de %q sem porta identificável — a forja precisa amarrar a fabricação a um serviço aberto", f.Nome))
			continue
		}
		if f.Alvo != "" {
			if alvo, fora := a.trilhos.foraDoEscopo([]string{f.Alvo}); fora {
				a.saida.Recusa("(falta)", nil, fmt.Sprintf("alvo %q fora do escopo desta corrida", alvo))
				continue
			}
		}
		if len(out) >= maxFaltasPorConsulta {
			a.saida.Recusa("(falta)", nil, fmt.Sprintf(
				"mais de %d pedido(s) de ferramenta numa consulta só — o excedente foi descartado",
				maxFaltasPorConsulta))
			break
		}
		out = append(out, f)
	}
	return out
}

func blocoFalta() string {
	return fmt.Sprintf(`
SOBRE O CAMPO "falta" — quando a ferramenta que você precisa NÃO EXISTE

A lista de ferramentas é o que há. Quando um serviço está aberto e NENHUMA
delas fala o protocolo dele, não escolha a mais parecida: isso gasta a rodada e
não toca o alvo. Exemplo real: com 1433 (MSSQL) aberta e sem cliente de MSSQL na
lista, propor o "mysqlbrute" devolve apenas
"172.20.15.9:1433 não respondeu como MySQL".

Nesse caso, NOMEIE a lacuna:

  "falta": [{"nome": "mssqlprobe",
             "porque": "1433/tcp aberta e nenhuma ferramenta da lista fala TDS",
             "faz": "autentica no MSSQL com usuário e senha e diz se a credencial foi aceita",
             "alvo": "172.20.15.9", "porta": 1433}]

O motor pode FABRICAR a ferramenta (ele pede o código, compila, testa contra um
alvo falso e só então aponta para o alvo real). Regras:

  - "nome": minúsculo, sem espaço — ele vira um diretório;
  - "porque": o FATO que motiva, com a porta;
  - "faz": UMA capacidade, a mais estreita que resolve. "diz se a credencial foi
    aceita" é fabricável; "framework completo de pós-exploração" não é;
  - "alvo" e "porta": obrigatórios, e a porta tem de constar ABERTA na base —
    sem isso não há fato para amarrar a fabricação;
  - se a ferramenta JÁ EXISTE na lista, isto não é lacuna: use-a em "acoes".

No máximo %d por consulta: fabricar é a operação mais cara que existe aqui, e
pedir duas não acelera — a segunda espera a primeira de qualquer forma.
`, maxFaltasPorConsulta)
}
