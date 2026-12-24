// Package ponte deixa um serviço externo LER missões encerradas do Cangaceiro (ex.: o
// Relatório de Ensino). O Cangaceiro nunca envia nada nem conhece o endereço do serviço:
// é sempre o serviço que pede. É o sentido contrário do pacote integ, em que o
// Cangaceiro consulta um sistema externo durante a missão.
//
// O contrato está em docs/CONTRATO-PONTE-MISSOES.md. Regra central: nenhuma resposta sai
// sem passar pela máscara (mascara.go).
package ponte

// VersaoContrato é a versão que o Cangaceiro fala.
const VersaoContrato = "1"

// Dossie é a resposta de GET /v1/missoes/{id}.
//
// Todo campo de texto passa pela máscara, MENOS os marcados com `ponte:"livre"`
// (identificadores, datas e enumerações que não carregam dado do alvo). O padrão é
// mascarar: um campo novo sem marca fica protegido.
type Dossie struct {
	Contrato    string          `json:"contrato" ponte:"livre"`
	Missao      MissaoDoc       `json:"missao"`
	Achados     []AchadoDoc     `json:"achados"`
	Fatos       []FatoDoc       `json:"fatos"`
	Hipoteses   []HipoteseDoc   `json:"hipoteses"`
	Capacidades []CapacidadeDoc `json:"capacidades"`
	Requisicoes RequisicoesDoc  `json:"requisicoes"`
}

// Resumo é um item de GET /v1/missoes.
type Resumo struct {
	ID        string         `json:"id" ponte:"livre"`
	Nome      string         `json:"nome"`
	Categoria string         `json:"categoria"`
	Situacao  string         `json:"situacao" ponte:"livre"`
	Inicio    string         `json:"inicio" ponte:"livre"`
	Fim       string         `json:"fim" ponte:"livre"`
	Achados   map[string]int `json:"achados" ponte:"livre"`
}

type MissaoDoc struct {
	ID        string `json:"id" ponte:"livre"`
	Nome      string `json:"nome"`
	Categoria string `json:"categoria"`
	Objetivo  string `json:"objetivo"`
	Situacao  string `json:"situacao" ponte:"livre"`
	Inicio    string `json:"inicio" ponte:"livre"`
	Fim       string `json:"fim" ponte:"livre"`
	Duracao   int    `json:"duracao_segundos"`
}

type AchadoDoc struct {
	Ref        string `json:"ref" ponte:"livre"`
	Titulo     string `json:"titulo"`
	Severidade string `json:"severidade" ponte:"livre"`
	Alvo       string `json:"alvo"`
	Detalhe    string `json:"detalhe"`
	Evidencia  string `json:"evidencia"`
	Hipotese   string `json:"hipotese" ponte:"livre"`
}

type FatoDoc struct {
	Ref       string `json:"ref" ponte:"livre"`
	Alvo      string `json:"alvo"`
	Resumo    string `json:"resumo"`
	Detalhe   string `json:"detalhe"`
	Confianca string `json:"confianca"`
	Hipotese  string `json:"hipotese" ponte:"livre"`
}

type HipoteseDoc struct {
	Ref      string `json:"ref" ponte:"livre"`
	Texto    string `json:"texto"`
	Teste    string `json:"teste"`
	Veredito string `json:"veredito" ponte:"livre"`
}

type CapacidadeDoc struct {
	Ref         string `json:"ref" ponte:"livre"`
	Tipo        string `json:"tipo"`
	Alvo        string `json:"alvo"`
	Resumo      string `json:"resumo"`
	Prova       string `json:"prova"`
	Precondicao string `json:"precondicao"`
}

type RequisicoesDoc struct {
	Total    int             `json:"total"`
	Enviadas int             `json:"enviadas"`
	Itens    []RequisicaoDoc `json:"itens"`
}

type RequisicaoDoc struct {
	Ref          string      `json:"ref" ponte:"livre"`
	Hora         string      `json:"hora" ponte:"livre"`
	Metodo       string      `json:"metodo"`
	URL          string      `json:"url"`
	Status       int         `json:"status"`
	CorpoEnviado string      `json:"corpo_enviado"`
	Resposta     RespostaDoc `json:"resposta"`
}

type RespostaDoc struct {
	Estado  string `json:"estado" ponte:"livre"`
	Tipo    string `json:"tipo"`
	Tamanho int    `json:"tamanho"`
	Texto   string `json:"texto"`
}

// Estados de uma resposta gravada.
const (
	RespCompleta = "completa"
	RespCortada  = "cortada"
	RespIlegivel = "ilegivel"
	RespVazia    = "vazia"
)
