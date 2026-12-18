# ssrf-sqli — faz um GET numa URL com cookie de sessão e imprime só o status HTTP (apesar do nome, não faz SSRF nem SQL injection)

## Propósito

O ssrf-sqli é uma ferramenta de linha de comando em Go que executa SSRF (Server-Side Request Forgery) e injeção SQL em uma URL específica, utilizando cookies de sessão fornecidos.

## Uso

### Comando de Uso

```
ssrf-sqli -url <URL> -session "<COOKIES>"
```

### Flags

- **-url**: URL de destino para a requisição SSRF. **(Obrigatório)**
  - Exemplo: `-url http://example.com`

- **-session**: Cookies de sessão para a requisição. **(Opcional)**
  - Exemplo: `-session "cookie1=value1; cookie2=value2"`

- **-json**: Formato de saída NDJSON. **(Opcional)**
  - Exemplo: `-json`

### Exemplo de Uso

```
ssrf-sqli -url http://example.com -session "session_id=12345" -json
```

## Formato de Saída

### NDJSON

Quando o formato NDJSON é ativado com a flag `-json`, a saída será no formato JSON, onde cada objeto representa um evento ou resultado:

```
{"url": "http://example.com", "status_code": 200}
```

### Saída Humana

Quando o formato NDJSON não é ativado, a saída será em formato humano legível:

```
Status Code: 200
```

## Restrições

- A ferramenta NÃO realiza qualquer ação destrutiva.
- A URL de destino deve ser fornecida via flag.
- Cookies de sessão são opcionais e só devem ser usados em ambientes controlados.
- A ferramenta NÃO embute alvos fixos; ela opera apenas com alvos fornecidos via argumentos/flags.

## Licença

Esta ferramenta é distribuída sob a licença MIT. Consulte o arquivo LICENSE para mais detalhes.
