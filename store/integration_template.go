package store

// IntegrationEndpoint descreve uma rota que o sistema integrado precisa expor.
type IntegrationEndpoint struct {
	Method   string `json:"metodo"`
	Path     string `json:"rota"`
	Required string `json:"obrigatorio"`
	Desc     string `json:"descricao"`
}

// IntegrationEndpoints é o CONTRATO v1: o operador cadastra só a URL base e o cangaceiro
// conversa com estas rotas ao vivo (nada é copiado para o banco do cangaceiro).
var IntegrationEndpoints = []IntegrationEndpoint{
	{"GET", "<url>/catalogo", "sim", "O que o sistema cobre: lista de framework/linguagem com nº de itens e versões. O cangaceiro lê ao conectar e a cada 10 min — é só o índice, para o planejador saber o que procurar sem chamar a rede a cada rodada."},
	{"GET", "<url>/itens?framework=&framework-version=&linguagem=&linguagem-version=&local=&q=&incluir_refutados=1", "sim", "As vulnerabilidades que casam com o que o cangaceiro detectou no alvo, no formato de item abaixo. Filtre do seu lado quando puder; o cangaceiro também filtra (versão, local, situação), então devolver a mais não quebra nada. Parâmetros ausentes = não filtrar."},
	{"GET", "<url>/itens/<id_externo>", "não", "Um item completo. Usado quando o agente pede um item que não veio numa consulta recente. Sem esta rota o agente refaz a consulta."},
	{"GET", "<url>  (alternativa: documento único)", "—", "Se <url>/catalogo não existir, o cangaceiro tenta a própria URL: se ela devolver o envelope com \"itens\" (todos), a conexão entra no modo DOCUMENTO — o catálogo é derivado dos itens, o documento é relido no máximo 1x por minuto (por conexão) e o filtro é feito pelo cangaceiro. Nada é gravado no banco. É o modo do cve-php em /api/integracao/laudos."},
}

// IntegrationField descreve um campo das respostas do contrato.
type IntegrationField struct {
	Path     string `json:"campo"`
	Required string `json:"obrigatorio"`
	Desc     string `json:"descricao"`
	Example  string `json:"exemplo,omitempty"`
}

// IntegrationFields é a especificação v1 das respostas.
var IntegrationFields = []IntegrationField{
	{"cangaceiro_integracao", "sim", "Versão do contrato. Hoje: \"1\".", `"1"`},
	{"fonte.id / nome / tipo / url / descricao", "recomendado", "Quem responde. fonte.id vira o id sugerido da conexão; tipo ex.: analise-codigo, sast, scanner.", `{"id":"cve-php","nome":"cve-php"}`},
	{"catalogo[].framework", "sim*", "(em /catalogo) Framework coberto, minúsculas. *framework OU linguagem.", `"laravel"`},
	{"catalogo[].linguagem", "sim*", "(em /catalogo) Linguagem do framework, ou a linguagem sozinha.", `"php"`},
	{"catalogo[].versoes", "não", "(em /catalogo) Faixas de versão cobertas.", `[">=13.40 <=13.48.0"]`},
	{"catalogo[].itens / por_severidade", "não", "(em /catalogo) Quantos itens e quantos por severidade.", `50 / {"alto":14,"medio":17}`},
	{"tags_padrao", "não", "(em /itens) Tags aplicadas a todo item que não as trouxer.", `{"framework":"laravel","linguagem":"php"}`},
	{"itens[] (ou item em /itens/<id>)", "sim", "Lista de itens no formato abaixo.", ""},
	{"id_externo", "recomendado", "Id estável do item no sistema de origem (o cangaceiro deriva um do título+onde se faltar).", `"20261217-225444/91190c6677d03071"`},
	{"titulo", "sim", "Resumo de uma linha.", ""},
	{"tags.framework", "sim*", "Framework afetado. *framework OU linguagem — é por aí que o item casa com o alvo.", `"laravel"`},
	{"tags.framework-version", "não", "Faixa afetada: 13.48.0, 13 / 13.x, >= > <= <, ^ ~, \"13.0 - 13.48\", vírgula/espaço = E, || = OU. Vazio = qualquer.", `">=13.40 <=13.48.0"`},
	{"tags.linguagem", "sim*", "php, javascript, python, java, go, ruby…", `"php"`},
	{"tags.linguagem-version", "não", "Faixa da linguagem (mesma sintaxe).", `">=8.2"`},
	{"tags.local", "não", "Onde a entrada do atacante chega: requests, query, body, json, headers, cookie, upload, path, session, queue, cache…", `["requests","query"]`},
	{"tags.componente / tags.cwe / tags.<outra>", "não", "Módulo, CWE e qualquer outra etiqueta chave→valor (mostrada ao agente).", `"Illuminate/Foundation/Http"`},
	{"severidade", "não", "critico | alto | medio | baixo | info (aceita critical/high/medium/low).", `"alto"`},
	{"situacao", "não", "CVE_CANDIDATA, COMPROVADO, PROVAVEL, HIPOTESE. REFUTADO/INVALIDO nunca viram hipótese.", `"COMPROVADO"`},
	{"cve", "não", "CVEs associadas.", `["CVE-2026-12345"]`},
	{"onde / entrada / mecanismo / efeito", "não", "Arquivo:linha, o que o atacante controla, a causa raiz, o que ganha.", ""},
	{"precondicao", "recomendado", "O que a APLICAÇÃO precisa fazer para ficar exposta — o planejador usa para decidir se vale testar.", ""},
	{"como_testar", "recomendado", "Teste decisivo do ponto de vista do código/lab.", ""},
	{"sinal_externo", "recomendado", "Como reconhecer/testar de FORA numa aplicação real (requisição, resposta esperada). O campo mais útil para o pentest.", ""},
	{"poc / correcao / referencias / extra", "não", "PoC, versão/commit que corrige, links e um objeto livre da origem.", ""},
}

// IntegrationExampleCatalog é a resposta de exemplo de GET <url>/catalogo.
const IntegrationExampleCatalog = `{
  "cangaceiro_integracao": "1",
  "fonte": {
    "id": "cve-php",
    "nome": "cve-php (auditoria de código PHP)",
    "tipo": "analise-codigo",
    "url": "http://127.0.0.1:8791/#/rodada/persistente/20261217-225444"
  },
  "catalogo": [
    {
      "framework": "laravel",
      "linguagem": "php",
      "versoes": [">=13.40 <=13.48.0"],
      "itens": 50,
      "por_severidade": { "alto": 14, "medio": 17, "baixo": 19 }
    }
  ]
}`

// IntegrationExampleItems é a resposta de exemplo de GET <url>/itens?framework=laravel&framework-version=13.48.0.
const IntegrationExampleItems = `{
  "cangaceiro_integracao": "1",
  "fonte": { "id": "cve-php", "nome": "cve-php (auditoria de código PHP)" },
  "tags_padrao": {
    "framework": "laravel",
    "framework-version": ">=13.40 <=13.48.0",
    "linguagem": "php",
    "linguagem-version": ">=8.2"
  },
  "itens": [
    {
      "id_externo": "20261217-225444/91190c6677d03071",
      "titulo": "FailOnUnknownFields ignora campos extras vindos da query string e de uploads",
      "tags": {
        "local": ["requests", "query", "upload"],
        "componente": "Illuminate/Foundation/Http",
        "cwe": "CWE-915"
      },
      "severidade": "alto",
      "situacao": "COMPROVADO",
      "onde": "src/Illuminate/Foundation/Http/FormRequest.php:236",
      "entrada": "Campos fora das regras enviados na query string (POST /rota?role=admin) ou como arquivo, mantendo o corpo esperado.",
      "mecanismo": "A checagem de campos desconhecidos inspeciona só o corpo ($this->request->all() / json()->all()), mas validationData() usa $this->all() = corpo + query + arquivos.",
      "efeito": "Campos que deveriam ser rejeitados passam e ficam em $request->all(): mass assignment de atributos controlados pelo atacante.",
      "precondicao": "FormRequest com #[FailOnUnknownFields] e controller que consome $request->all()/input() em vez de validated().",
      "como_testar": "FormRequest com #[FailOnUnknownFields] e regra name=required; POST /x?role=admin com corpo name=ok: a validação passa e $request->all()['role'] existe.",
      "sinal_externo": "Num endpoint que recusa campo desconhecido no corpo (422 'campo proibido'), repetir o mesmo campo na QUERY STRING: se voltar 200/201 e o atributo aparecer no recurso (ex.: role/is_admin), está vulnerável.",
      "poc": "curl -X POST 'https://alvo/api/perfil?role=admin' -d 'name=ok'",
      "correcao": "Usar $request->validated()/safe() no controller; comparar contra $this->all() na checagem.",
      "referencias": ["http://127.0.0.1:8791/#/rodada/persistente/20261217-225444"],
      "extra": { "nonce": "91190c6677d03071" }
    }
  ]
}`
