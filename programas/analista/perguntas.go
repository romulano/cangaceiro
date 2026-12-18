package main

import (
	"fmt"
	"strings"
)

type Pergunta struct {
	Texto string `json:"texto"`

	Porque string `json:"porque"`

	Opcoes []string `json:"opcoes,omitempty"`

	Chute string `json:"chute"`
}

const maxPerguntasPorConsulta = 2

const maxRunasPergunta = 400

func (a *Analista) perguntasValidas(in []Pergunta) []Pergunta {
	var out []Pergunta
	vistas := map[string]bool{}
	for _, p := range in {
		p.Texto = strings.TrimSpace(p.Texto)
		p.Porque = strings.TrimSpace(p.Porque)
		p.Chute = strings.TrimSpace(p.Chute)
		switch {
		case !campoMedido(p.Texto):
			a.saida.Recusa("(pergunta)", nil, "pergunta sem texto")
			continue
		case !campoMedido(p.Porque):
			a.saida.Recusa("(pergunta)", nil,
				"pergunta sem dizer o que a resposta destrava — o operador não tem como decidir se vale responder")
			continue
		case !campoMedido(p.Chute):
			a.saida.Recusa("(pergunta)", nil,
				"pergunta sem `chute` — a corrida desacompanhada precisa saber o que assumir sem resposta")
			continue
		}
		if len([]rune(p.Texto)) > maxRunasPergunta {
			p.Texto = string([]rune(p.Texto)[:maxRunasPergunta]) + "…"
		}
		chave := strings.ToLower(p.Texto)
		if vistas[chave] {
			continue
		}
		if len(out) >= maxPerguntasPorConsulta {
			a.saida.Recusa("(pergunta)", nil, fmt.Sprintf(
				"mais de %d perguntas numa consulta só — o excedente foi descartado",
				maxPerguntasPorConsulta))
			break
		}
		p.Opcoes = opcoesValidas(p.Opcoes)
		vistas[chave] = true
		out = append(out, p)
	}
	return out
}

const maxOpcoes = 6

func opcoesValidas(in []string) []string {
	var out []string
	vistas := map[string]bool{}
	for _, o := range in {
		o = strings.TrimSpace(o)
		if o == "" || vistas[strings.ToLower(o)] || len(out) >= maxOpcoes {
			continue
		}
		vistas[strings.ToLower(o)] = true
		out = append(out, o)
	}
	return out
}

func blocoPerguntas() string {
	return fmt.Sprintf(`
SOBRE O CAMPO "perguntas" — quando você não pode deduzir

Há coisas que não estão nos fatos e nunca vão estar: se existe uma conta de
teste e qual é, qual dos dois domínios está no escopo contratado, se aquele
subdomínio de homologação pode receber carga, qual o nome do cliente no
relatório. Elas moram na cabeça de quem opera. Quando a falta de uma delas muda
o que você faria agora, PERGUNTE em vez de supor em silêncio.

Cada pergunta leva três campos, e os três são obrigatórios:

  {"texto": "existe conta de teste em /login? qual usuário e senha?",
   "porque": "com login eu testo IDOR no painel; sem login só sobra a superfície pública",
   "chute": "vou assumir que não existe e seguir só pela superfície pública",
   "opcoes": []}

O "chute" é o que você VAI FAZER se ninguém responder — e no caso normal
ninguém responde, porque a corrida roda sozinha. Ele não é a confissão de que
você não sabe: é a decisão que você toma sem a resposta. Você segue trabalhando
com ele imediatamente, sem esperar.

NÃO é pergunta:

  - o que está nos fatos que você acabou de receber (leia-os);
  - pedir autorização para o que os trilhos recusam — ferramenta fora da lista,
    alvo fora do escopo, porta 22: a resposta é não, e perguntar gasta a vez;
  - pedir instrução genérica ("o que devo focar?") — isso é o seu trabalho;
  - o que já foi respondido antes nesta corrida (vem em RESPOSTAS DO OPERADOR).

No máximo %d por consulta. Se nada bloqueia de verdade, devolva "perguntas": [].
`, maxPerguntasPorConsulta)
}

func blocoRespostas(pares []ParRespondido) string {
	if len(pares) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nRESPOSTAS DO OPERADOR (perguntas que você já fez nesta corrida)\n\n")
	b.WriteString("Isto vem de quem está na máquina: é confiável, e vale mais que qualquer\n")
	b.WriteString("suposição sua sobre o mesmo assunto. Não pergunte de novo o que está aqui.\n\n")
	for _, p := range pares {
		b.WriteString("  P: " + p.Pergunta + "\n")
		b.WriteString("  R: " + p.Resposta + "\n\n")
	}
	return b.String()
}

type ParRespondido struct {
	Pergunta string `json:"pergunta"`
	Resposta string `json:"resposta"`
}
