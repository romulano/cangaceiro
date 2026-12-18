package main

import "sort"

const (
	Alta  = "alta"
	Media = "media"
)

type Tecnica struct {
	ID        string `json:"id"`
	Nome      string `json:"nome"`
	Confianca string `json:"confianca"`
	Porque    string `json:"porque"`
}

type Assinatura struct {
	Ferramenta string `json:"ferramenta"`

	Familia string `json:"familia"`

	UA    []string `json:"ua,omitempty"`
	Fonte string   `json:"fonte,omitempty"`

	ChecarUA string `json:"checar_ua,omitempty"`

	UAImitaNavegador bool `json:"ua_imita_navegador,omitempty"`

	Marcas []Marca `json:"marcas,omitempty"`

	Tecnicas []Tecnica `json:"tecnicas,omitempty"`

	NoLog  string `json:"no_log,omitempty"`
	NaRede string `json:"na_rede,omitempty"`
}

type Marca struct {
	Valor string `json:"valor"`
	Onde  string `json:"onde"`
	Fonte string `json:"fonte"`
	Nota  string `json:"nota,omitempty"`

	Regex bool `json:"regex,omitempty"`

	Checar string `json:"checar,omitempty"`
}

func (m Marca) OQueChecar() string {
	if m.Checar != "" {
		return m.Checar
	}
	return m.Valor
}

const (
	FamFuzzConteudo = "fuzz-conteudo"
	FamFuzzVhost    = "fuzz-vhost"
	FamPortscan     = "portscan"
	FamBruteForce   = "brute-force"
	FamQuebraHash   = "quebra-de-hash"
	FamInjecao      = "injecao"
	FamEnumRede     = "enumeracao-de-rede"
	FamEnumDominio  = "enumeracao-de-dominio"
	FamSegredo      = "coleta-de-segredo"
	FamWAF          = "sondagem-de-waf"
	FamCVE          = "sondagem-de-cve"
	FamShell        = "shell-reversa"
	FamPosExplora   = "pos-exploracao"
	FamSSRF         = "ssrf"
	FamAPI          = "superficie-de-api"
)

var catalogo = map[string]Assinatura{
	"ctfmotor": {
		Familia: FamAPI,
		UA:      []string{"Mozilla/5.0 (compatible; ctfmotor)"},
		Fonte:   "ctfmotor/probe.go:151",
		Tecnicas: []Tecnica{
			{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
				"as sondas embutidas visitam a base web e procuram configuração exposta, actuator, dotfile"},
			{"T1083", "File and Directory Discovery", Media,
				"vale para o web-loot e o dotfile-exposto, que procuram arquivo deixado no servidor"},
		},
		NoLog: "requisições à raiz e a caminhos de configuração conhecidos (/.env, /actuator, /.git/config) " +
			"com User-Agent que se anuncia compatível e traz o nome da ferramenta",
		NaRede: "poucas requisições por base, bem espaçadas, sem os assets que um navegador pediria em volta",
	},
	"dirfuzz": {
		Familia: FamFuzzConteudo,
		UA:      []string{"dirfuzz/"},
		Fonte:   "dirfuzz/main.go:644",
		Tecnicas: []Tecnica{{"T1595.003", "Active Scanning: Wordlist Scanning", Alta,
			"varredura de conteúdo web por dicionário, que é a definição da sub-técnica"}},
		NoLog:  "rajada de requisições a caminhos que não existem (404/403) de uma origem só, na ordem de uma wordlist",
		NaRede: "muitas requisições HTTP curtas e sequenciais para a mesma base, com User-Agent próprio",
	},
	"vhostfuzz": {
		Familia: FamFuzzVhost,
		UA:      []string{"vhostfuzz/"},
		Fonte:   "vhostfuzz/main.go:435",
		Tecnicas: []Tecnica{{"T1595.003", "Active Scanning: Wordlist Scanning", Alta,
			"varredura de nomes de vhost por dicionário"}},
		NoLog:  "muitas requisições ao MESMO IP com cabeçalho Host diferente a cada uma",
		NaRede: "Host variando por requisição sobre a mesma conexão/base",
	},
	"portscan": {
		Familia: FamPortscan,
		Tecnicas: []Tecnica{
			{"T1046", "Network Service Discovery", Alta, "descoberta de serviço por varredura de porta"},
			{"T1595.001", "Active Scanning: Scanning IP Blocks", Media,
				"vale quando o alvo é faixa (CIDR); contra host único é T1046 sozinho"},
		},
		NoLog:  "conexões recusadas em muitas portas distintas do mesmo host, em janela curta",
		NaRede: "SYN para muitas portas distintas de uma origem só",
	},
	"httpbrute": {
		Familia: FamBruteForce,
		UA:      []string{"httpbrute/"},
		Fonte:   "httpbrute/main.go:422",
		Tecnicas: []Tecnica{{"T1110.001", "Brute Force: Password Guessing", Alta,
			"tentativa de par usuário/senha contra autenticação HTTP"}},
		NoLog:  "muitas falhas de autenticação da mesma origem, contra um ou poucos usuários",
		NaRede: "POST repetido ao mesmo endpoint de login com corpo variando",
	},
	"formbrute":   {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: logBrute, NaRede: redeBrute},
	"ftpbrute":    {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: logBrute, NaRede: "sessões FTP repetidas com USER/PASS variando"},
	"smbbrute":    {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: logBrute, NaRede: "autenticações SMB repetidas da mesma origem"},
	"mysqlbrute":  {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: logBrute, NaRede: "handshakes MySQL repetidos com credencial variando"},
	"telnetbrute": {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: logBrute, NaRede: "sessões telnet repetidas com login variando"},
	"otpbrute":    {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: "muitas tentativas de código de segundo fator para a mesma conta", NaRede: redeBrute},
	"wpcrack":     {Familia: FamBruteForce, Tecnicas: bruteGuessing(), NoLog: "falhas de login em /wp-login.php ou /xmlrpc.php em volume", NaRede: redeBrute},
	"kerbrute": {
		Familia: FamBruteForce,
		Tecnicas: []Tecnica{
			{"T1110.003", "Brute Force: Password Spraying", Alta, "uma senha contra muitos usuários do domínio"},
			{"T1087.002", "Account Discovery: Domain Account", Alta,
				"a enumeração de usuário por pré-autenticação Kerberos é descoberta de conta"},
		},
		NoLog:  "eventos 4768/4771 em volume, com muitos nomes de usuário distintos da mesma origem",
		NaRede: "AS-REQ Kerberos repetidos para principals diferentes",
	},
	"sshcred": {
		Familia: FamBruteForce,
		Tecnicas: []Tecnica{
			{"T1110.001", "Brute Force: Password Guessing", Alta, "mede onde um par credencial autentica"},
			{"T1021.004", "Remote Services: SSH", Alta, "o acesso válido resultante é por SSH"},
			{"T1078", "Valid Accounts", Media, "vale quando a credencial era legítima e foi reusada"},
		},
		NoLog:  "`Accepted password` ou `Failed password` para o mesmo usuário em vários hosts, da mesma origem",
		NaRede: "sessões SSH curtas e sucessivas para hosts diferentes",
	},
	"hashcrack":     {Familia: FamQuebraHash, Tecnicas: quebra(), NoLog: logOffline, NaRede: naRedeOffline},
	"flasksigcrack": {Familia: FamQuebraHash, Tecnicas: quebra(), NoLog: logOffline, NaRede: naRedeOffline},
	"awssigcrack":   {Familia: FamQuebraHash, Tecnicas: quebra(), NoLog: logOffline, NaRede: naRedeOffline},

	"lfiprobe": {
		Familia: FamInjecao,
		UA:      []string{"lfiprobe"},
		Fonte:   "lfiprobe/main.go:21",
		Marcas: []Marca{
			{Valor: "../", Onde: "uri", Fonte: "lfiprobe/payloads.go:34",
				Nota: "travessia de diretório; sozinha tem falso positivo alto — use junto do arquivo alvo"},
			{Valor: "etc/passwd", Onde: "uri", Fonte: "lfiprobe/loot.go:265",
				Nota: "o primeiro arquivo que a sonda tenta ler, e o único cuja prova é inequívoca"},
		},
		Tecnicas: []Tecnica{
			{"T1190", "Exploit Public-Facing Application", Alta, "explora falha de inclusão de arquivo na aplicação exposta"},
			{"T1083", "File and Directory Discovery", Alta, "o objetivo é ler arquivo do sistema de arquivos do alvo"},
		},
		NoLog:  "centenas de requisições com `../` e caminhos de sistema no mesmo parâmetro",
		NaRede: "parâmetro com travessia repetida, variando profundidade e codificação",
	},
	"rceprobe": {
		Familia: FamInjecao,
		UA:      []string{"rceprobe"},
		Fonte:   "rceprobe/main.go:21",
		Marcas: []Marca{
			{Valor: "$((13*37))", Onde: "uri", Fonte: "rceprobe/payloads.go:34",
				Nota: "a conta que PROVA execução: o 481 na resposta só existe se um shell avaliou. Não aparece em tráfego legítimo"},
			{Valor: "echo${IFS}", Onde: "uri", Fonte: "rceprobe/payloads.go:58",
				Nota: "variante que passa por filtro de espaço; `${IFS}` em parâmetro não tem uso legítimo"},
		},
		Tecnicas: []Tecnica{
			{"T1190", "Exploit Public-Facing Application", Alta, "injeta comando na aplicação exposta"},
			{"T1059", "Command and Scripting Interpreter", Alta, "o efeito buscado é executar comando no alvo"},
		},
		NoLog:  "parâmetro com separador de shell (`;`, `|`, `$(`) e `echo` de marcador",
		NaRede: "doze tentativas por ponto marcado, cada uma com um separador diferente",
	},
	"sstiprobe": {
		Familia: FamInjecao,
		UA:      []string{"sstiprobe"},
		Fonte:   "sstiprobe/main.go:22",
		Marcas: []Marca{
			{Valor: `\{\{[0-9]{4}\*[0-9]{4}\}\}`, Onde: "uri", Regex: true,
				Fonte: "sstiprobe/motores.go:19", Checar: "{{%s}}",
				Nota: "delimitador Jinja2/Twig com conta de quatro por quatro dígitos: é o molde do payload, e a conta sorteada não cabe numa cadeia fixa"},
			{Valor: `\$\{[0-9]{4}\*[0-9]{4}\}`, Onde: "uri", Regex: true,
				Fonte: "sstiprobe/motores.go:25", Checar: "${%s}",
				Nota: "delimitador Freemarker/JSP EL com a mesma conta"},
		},
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"injeção de template do lado do servidor"}},
		NoLog:  "parâmetro com `{{…}}`, `${…}` ou `<%=…%>` e uma conta aritmética dentro",
		NaRede: "payloads de template por motor, com nonce em volta da conta",
	},
	"xssprobe": {
		Familia: FamInjecao,
		UA:      []string{"xssprobe"},
		Fonte:   "xssprobe/main.go:23",
		Tecnicas: []Tecnica{{"T1059.007", "Command and Scripting Interpreter: JavaScript", Media,
			"o payload é JavaScript, mas a execução é no navegador da vítima; o mapeamento vale para a cadeia, não para o host"}},
		NoLog:  "parâmetro com `<script`, `onerror=`, `javascript:` refletido na resposta",
		NaRede: "payloads de XSS variando contexto (atributo, tag, JS)",
	},
	"sqlidump": {
		Familia: FamInjecao,
		UA:      []string{"sqlidump/1.0"},
		Fonte:   "sqlidump/oracle.go:123",
		Tecnicas: []Tecnica{
			{"T1190", "Exploit Public-Facing Application", Alta, "injeção de SQL na aplicação exposta"},
			{"T1005", "Data from Local System", Media, "o dump do esquema e das tabelas é coleta de dado do alvo"},
		},
		NoLog:  "parâmetro com `UNION SELECT`, `information_schema`, `SLEEP(`, ou erro de SQL na resposta",
		NaRede: "requisições sucessivas ao mesmo endpoint com o parâmetro crescendo em sintaxe SQL",
	},
	"blindsqli": {
		Familia: FamInjecao,
		UA:      []string{"blindsqli/1.0"},
		Fonte:   "blindsqli/main.go:260",
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"injeção de SQL cega, por tempo ou por booleano"}},
		NoLog:  "muitas requisições iguais ao mesmo parâmetro, com tempo de resposta em degraus (`SLEEP`), ou diferença só no tamanho",
		NaRede: "um caractere extraído por requisição: volume alto e payload quase idêntico",
	},
	"uploadprobe": {
		Familia: FamInjecao,
		UA:      []string{"uploadprobe/"},
		Fonte:   "uploadprobe/main.go:440",
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"testa upload de arquivo que o servidor executaria"}},
		NoLog:  "multipart repetido ao mesmo endpoint, com extensão e Content-Type variando (.php, .phtml, .jsp)",
		NaRede: "POSTs multipart sucessivos com corpos pequenos e nomes de arquivo suspeitos",
	},
	"ssrfscan": {
		Familia: FamSSRF,
		UA:      []string{"ssrfscan/"},
		Fonte:   "ssrfscan/main.go:370",
		Tecnicas: []Tecnica{
			{"T1190", "Exploit Public-Facing Application", Alta, "abusa de requisição do lado do servidor"},
			{"T1046", "Network Service Discovery", Media,
				"quando o SSRF é usado para varrer a rede interna a partir do alvo"},
		},
		NoLog:  "parâmetro com URL apontando para 127.0.0.1, 169.254.169.254 ou faixa interna",
		NaRede: "do lado do alvo: conexões de saída para o metadata do provedor ou para a própria rede",
	},
	"gqlprobe": {
		Familia:  FamAPI,
		UA:       []string{"gqlprobe/"},
		Fonte:    "gqlprobe/main.go:23",
		ChecarUA: "gqlprobe",
		Tecnicas: []Tecnica{{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
			"sonda introspecção e configuração do endpoint GraphQL"}},
		NoLog:  "POST em /graphql com `__schema` ou `__type` no corpo",
		NaRede: "consulta de introspecção GraphQL, normalmente desligada em produção",
	},
	"apisurf": {
		Familia: FamAPI,
		UA:      []string{"apisurf"},
		Fonte:   "apisurf/http.go:92",
		Tecnicas: []Tecnica{{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
			"mapeia a superfície da API"}},
		NoLog:  "varredura de rotas de API com User-Agent de navegador que termina em `apisurf`",
		NaRede: "UA que imita Chrome e traz o nome da ferramenta no fim — é o que o torna detectável",
	},
	"authzprobe": {
		Familia: FamAPI,
		UA:      []string{"authzprobe"},
		Fonte:   "authzprobe/main.go:23",
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Media,
			"compara a mesma requisição sob identidades diferentes; é teste de autorização, não exploração por si"}},
		NoLog:  "a MESMA requisição repetida com tokens/cookies de contas diferentes, em segundos",
		NaRede: "pares de requisições idênticas trocando só o cabeçalho de autenticação",
	},
	"jwtprobe": {
		Familia: FamInjecao,
		UA:      []string{"jwtprobe"},
		Fonte:   "jwtprobe/main.go:20",
		Tecnicas: []Tecnica{
			{"T1606.001", "Forge Web Credentials: Web Cookies", Alta, "forja token JWT"},
			{"T1110.002", "Brute Force: Password Cracking", Media, "quando quebra o segredo HMAC do token"},
		},
		NoLog:  "tokens JWT com `alg: none`, assinatura inválida ou `kid` manipulado chegando à aplicação",
		NaRede: "requisições com JWT malformado ou assinado com segredo fraco",
	},
	"gitdump": {
		Familia: FamSegredo,
		UA:      []string{"Mozilla/5.0 (compatible; gitdump/1.0)"},
		Fonte:   "gitdump/main.go:22",
		Marcas: []Marca{
			{Valor: "/.git/", Onde: "caminho", Fonte: "gitdump/main.go:166",
				Nota: "o alvo é o diretório .git exposto; não há uso legítimo de /.git/ por cliente externo"},
		},
		Tecnicas: []Tecnica{
			{"T1083", "File and Directory Discovery", Alta, "reconstrói a árvore do repositório exposto"},
			{"T1552.001", "Unsecured Credentials: Credentials In Files", Alta,
				"o valor do dump é o segredo versionado por acidente"},
		},
		NoLog:  "requisições a /.git/HEAD, /.git/config, /.git/objects/…",
		NaRede: "centenas de GETs sob o mesmo prefixo /.git/",
	},
	"viteleak": {
		Familia: FamSegredo,
		Tecnicas: []Tecnica{{"T1552.001", "Unsecured Credentials: Credentials In Files", Alta,
			"procura segredo embutido no bundle servido ao navegador"}},
		NoLog:  "download dos bundles JS e dos source maps (`.js.map`) por um cliente que não é navegador",
		NaRede: "GET de assets e de .map sem as requisições de página que um navegador faria em volta",
	},
	"supaprobe": {
		Familia: FamSegredo,
		UA:      []string{"supaprobe/"},
		Fonte:   "supaprobe/supabase.go:59",
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"mede o que a chave do Supabase abre sem Row Level Security"}},
		NoLog:  "consultas à API REST do Supabase com a anon key, listando tabelas",
		NaRede: "GETs a /rest/v1/<tabela> com apikey no cabeçalho",
	},
	"ghdork": {
		Familia: FamSegredo,
		Tecnicas: []Tecnica{{"T1593.002", "Search Open Websites/Domains: Search Engines", Alta,
			"busca por segredo em código público, fora da infraestrutura do alvo"}},
		NoLog:  "nada no alvo: a busca acontece no GitHub. O que aparece é o USO da chave encontrada, depois",
		NaRede: "nenhum tráfego com o alvo",
	},
	"wafprobe": {
		Familia: FamWAF,
		UA:      []string{"wafprobe/"},
		Fonte:   "wafprobe/main.go:190",
		Tecnicas: []Tecnica{{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
			"identifica e mede o WAF antes do resto"}},
		NoLog:  "poucas requisições com payload deliberadamente ruidoso, para ver o que o WAF bloqueia",
		NaRede: "sequência curta de payloads conhecidos, cada um esperando um 403",
	},
	"wafw00f": {
		Familia:          FamWAF,
		UA:               []string{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:130.0) Gecko/20100101 Firefox/130.0"},
		UAImitaNavegador: true,
		Fonte:            "wafw00f/sonda.go:20",
		Marcas: []Marca{
			{Valor: "", Onde: "ua", Fonte: "wafw00f/sonda.go:207",
				Nota: "uma das sondas manda a requisição SEM User-Agent de propósito — requisição sem UA é sinal por si"},
		},
		Tecnicas: []Tecnica{{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
			"identifica o WAF pela resposta a sondas conhecidas"}},
		NoLog:  "um par de requisições à raiz, uma delas sem User-Agent nenhum",
		NaRede: "UA de Firefox 130 fixo, e uma requisição sem UA",
	},
	"cvecheck": {
		Familia: FamCVE,
		UA:      []string{"cvecheck/"},
		Fonte:   "cvecheck/nvd.go:25",
		Tecnicas: []Tecnica{{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
			"casa banner de serviço com CVE conhecida"}},
		NoLog:  "nada além da leitura de banner; a consulta de CVE é feita contra a NVD, não contra o alvo",
		NaRede: "conexão curta para ler banner",
	},
	"cveexploit": {
		Familia: FamCVE,
		UA:      []string{"cveexploit/"},
		Fonte:   "cveexploit/registro.go:265",
		Marcas: []Marca{
			{Valor: "() { :; };", Onde: "ua", Fonte: "cveexploit/registro.go:156",
				Nota: "Shellshock: função de ambiente no User-Agent, Referer e Cookie. Não existe em tráfego legítimo"},
		},
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"dispara exploração de CVE conhecida contra o serviço"}},
		NoLog:  "requisição a caminho CGI com cabeçalho contendo definição de função shell",
		NaRede: "payload de CVE específica; o rastro depende da CVE",
	},
	"desync": {
		Familia: FamInjecao,
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"dessincroniza o parsing entre proxy e servidor (request smuggling)"}},
		NoLog:  "requisições com Content-Length E Transfer-Encoding juntos, ou TE obfuscado",
		NaRede: "corpo HTTP que o proxy e o servidor leem com tamanhos diferentes",
	},
	"cachepoison": {
		Familia: FamInjecao,
		Tecnicas: []Tecnica{{"T1190", "Exploit Public-Facing Application", Alta,
			"envenena o cache por cabeçalho não versionado"}},
		NoLog:  "requisições ao mesmo recurso com cabeçalhos X-Forwarded-Host/X-Original-Url variando",
		NaRede: "cabeçalhos de reescrita de host repetidos contra recurso cacheável",
	},
	"corsprobe": {
		Familia: FamAPI,
		UA:      []string{"corsprobe"},
		Fonte:   "corsprobe/main.go:22",
		Tecnicas: []Tecnica{{"T1595.002", "Active Scanning: Vulnerability Scanning", Alta,
			"mede a política de CORS do endpoint"}},
		NoLog:  "requisições com `Origin` de domínio arbitrário, inclusive `null`",
		NaRede: "preflights OPTIONS e GETs com Origin variando",
	},
	"smbinfo":  {Familia: FamEnumRede, Tecnicas: enumRede(), NoLog: "sessões SMB nulas e consultas de compartilhamento", NaRede: "negociação SMB seguida de enumeração de share"},
	"rpcmap":   {Familia: FamEnumRede, Tecnicas: enumRede(), NoLog: "consultas ao endpoint mapper (135/tcp)", NaRede: "bind RPC seguido de enumeração de interfaces"},
	"snmpenum": {Familia: FamEnumRede, Tecnicas: enumRede(), NoLog: "GETs SNMP com community `public`", NaRede: "UDP/161 com community de dicionário"},
	"redisprobe": {Familia: FamEnumRede, Tecnicas: []Tecnica{
		{"T1046", "Network Service Discovery", Alta, "sonda Redis sem autenticação"},
		{"T1005", "Data from Local System", Media, "quando lê chaves do banco exposto"},
	}, NoLog: "comandos INFO/CONFIG GET de origem externa", NaRede: "protocolo Redis em texto, sem AUTH antes"},
	"mongoprobe": {Familia: FamEnumRede, Tecnicas: enumRede(), NoLog: "listagem de bancos sem autenticação", NaRede: "handshake MongoDB sem credencial"},
	"ldapenum": {Familia: FamEnumDominio, Tecnicas: []Tecnica{
		{"T1087.002", "Account Discovery: Domain Account", Alta, "enumera contas do diretório"},
		{"T1069.002", "Permission Groups Discovery: Domain Groups", Alta, "enumera grupos do diretório"},
	}, NoLog: "bind LDAP anônimo e buscas de escopo amplo", NaRede: "searchRequest LDAP com filtro abrangente"},
	"dnsenum": {Familia: FamEnumRede, Tecnicas: []Tecnica{
		{"T1590.002", "Gather Victim Network Information: DNS", Alta, "coleta registros e tenta transferência de zona"},
		{"T1595.003", "Active Scanning: Wordlist Scanning", Media, "quando enumera subdomínio por dicionário"},
	}, NoLog: "muitas consultas NXDOMAIN ao mesmo domínio; tentativa de AXFR", NaRede: "AXFR recusado e rajada de consultas de nome"},
	"privesc": {Familia: FamPosExplora, Tecnicas: []Tecnica{
		{"T1548", "Abuse Elevation Control Mechanism", Alta, "procura caminho de escalada no host já acessado"},
		{"T1083", "File and Directory Discovery", Alta, "varre o sistema de arquivos procurando SUID, capability e configuração"},
	}, NoLog: "DENTRO do alvo: leitura massiva de /etc, busca por SUID, enumeração de cron", NaRede: "nenhum — roda no host comprometido"},
	"pspy": {Familia: FamPosExplora, Tecnicas: []Tecnica{
		{"T1057", "Process Discovery", Alta, "observa processos que nascem no host, sem privilégio"},
	}, NoLog: "DENTRO do alvo: leitura contínua de /proc", NaRede: "nenhum — roda no host comprometido"},
	"revlistener": {Familia: FamShell, Tecnicas: []Tecnica{
		{"T1059", "Command and Scripting Interpreter", Alta, "recebe a shell e executa comando no alvo"},
		{"T1571", "Non-Standard Port", Media, "quando a escuta está em porta fora do uso do serviço"},
	}, NoLog: "no alvo: processo de shell com saída para IP externo", NaRede: "conexão DE DENTRO para fora, persistente, com tráfego interativo em texto"},
	"oobcatch": {Familia: FamShell, Tecnicas: []Tecnica{
		{"T1071", "Application Layer Protocol", Alta, "confirma a falha por retorno fora de banda (DNS/HTTP)"},
	}, NoLog: "consulta DNS ou requisição HTTP do ALVO para um domínio/IP que ele não deveria conhecer", NaRede: "egresso do alvo para o coletor — o sinal mais confiável de SSRF/XXE/RCE cega"},
	"tcprelay": {Familia: FamPosExplora, Tecnicas: []Tecnica{
		{"T1572", "Protocol Tunneling", Alta, "repassa porta para pivotar na rede interna"},
	}, NoLog: "conexões de um host interno para outro, originadas pelo host comprometido", NaRede: "túnel TCP persistente com volume assimétrico"},
}

const (
	logBrute      = "muitas falhas de autenticação da mesma origem em janela curta"
	redeBrute     = "POSTs repetidos ao mesmo endpoint de autenticação, com o corpo variando"
	logOffline    = "nada: a quebra é OFFLINE, no equipamento de quem testa. O que se detecta é o USO da senha quebrada, depois"
	naRedeOffline = "nenhum tráfego com o alvo"
)

func bruteGuessing() []Tecnica {
	return []Tecnica{{"T1110.001", "Brute Force: Password Guessing", Alta,
		"tentativa de senha contra um serviço de autenticação"}}
}

func quebra() []Tecnica {
	return []Tecnica{{"T1110.002", "Brute Force: Password Cracking", Alta,
		"quebra de hash ou de assinatura fora do alvo"}}
}

func enumRede() []Tecnica {
	return []Tecnica{{"T1046", "Network Service Discovery", Alta,
		"enumeração de serviço de rede já identificado"}}
}

func Assinaturas() []Assinatura {
	nomes := make([]string, 0, len(catalogo))
	for n := range catalogo {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	out := make([]Assinatura, 0, len(nomes))
	for _, n := range nomes {
		a := catalogo[n]
		a.Ferramenta = n
		out = append(out, a)
	}
	return out
}

func AssinaturaDe(ferramenta string) (Assinatura, bool) {
	a, ok := catalogo[ferramenta]
	if !ok {
		return Assinatura{}, false
	}
	a.Ferramenta = ferramenta
	return a, true
}
