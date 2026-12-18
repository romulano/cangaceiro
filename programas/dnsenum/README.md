# dnsenum — consulta DNS, AXFR, brute de subdomínio e SRV de AD

**Substitui:** `dig @<dc> <zona> AXFR`, `dig <tipo>`, os laços de shell de brute de
subdomínio (`logs/12-dns-brute.txt` da ctf-08) e a caça manual aos `_msdcs`.

**Por que existe:** DNS é o primeiro serviço útil de todo DC (ctf-07 e ctf-08). O `dig`
resolve uma consulta por vez; o que o playbook realmente faz é AXFR **em cada NS**, brute
de wordlist e varredura de SRV — três laços serializados. Aqui vira um processo só, com
resolver próprio escrito no wire format (zero dependência, roda em container sem `dig`).

## Build

```bash
cd programas/dnsenum && go build -o dnsenum .
```

## Compatibilidade

Aceita o dialeto do `dig` — `dnsenum @172.20.15.122 alvo-d.lab AXFR` funciona igual,
inclusive `+short` (como `-short`) e `+cmd`/`+noall` (aceitos e ignorados). Cada registro
sai no formato do dig (`nome.  ttl  IN  TIPO  valor`), então os logs continuam
comparáveis com os `ctf-*/logs/` já existentes. Tipo desconhecido vira `TYPE48` com o
rdata em hex, também como o dig.

Tipos com parse próprio: A, AAAA, CNAME, NS, SOA, PTR, MX, TXT, SRV, HINFO, CAA.
Consulta por UDP e refaz por TCP quando a resposta vem truncada (TC=1).

## Modos

| flag | o que faz |
|---|---|
| `-axfr` | tenta transferência de zona **em cada NS da zona**, não só no servidor informado |
| `-srv` | consulta os 12 SRV que revelam a topologia AD (`_ldap._tcp.dc._msdcs`, `_kerberos`, `_gc`, `_kpasswd`, …) |
| `-w lista` | brute force paralelo de subdomínio, **com detecção de wildcard** antes de começar |
| `-x <ip\|cidr>` | PTR reverso de um IP ou de um /24 inteiro |
| `-all` | `-axfr -srv` + SOA/NS/ANY/MX/TXT/A |
| `-ctf-host` | imprime `ctf-host add <ip> <nomes>` pronto para colar |

A detecção de wildcard é o que evita o resultado-lixo clássico: em zona com `*.dominio`,
toda palavra "existe" — o programa aprende o IP do coringa e descarta o que casar com ele.

## Uso

```bash
dnsenum -h

# AXFR como no ctf-07
dnsenum -d alvo-d.lab -s 172.20.15.122 -axfr
dnsenum @172.20.15.122 alvo-d.lab AXFR          # forma dig, idêntica

# tudo que um DC entrega
dnsenum -d corp-a.lab -s 172.20.2.67 -all -o logs/05-dns.txt

# brute de subdomínio + registro dos nomes
dnsenum -d alvo-b.lab -s 172.20.11.152 \
        -w seclists/Discovery/DNS/subdomains-top1million-5000.txt -threads 60 -ctf-host

# PTR da faixa inteira
dnsenum -s 172.20.2.67 -x 172.20.2.0/24
```

## Saída NDJSON (`-json`)

`-json` **acrescenta** um modo, não substitui nada: sem a flag a saída de texto é a de
sempre, byte a byte. Com a flag, o texto sai do stdout (para o stream ficar parseável),
o progresso continua no **stderr** e o `-o` continua gravando o texto em arquivo. Cada
evento é uma linha JSON escrita **na hora** (streaming com flush), não um despejo no fim.

```bash
dnsenum -d alvo-d.lab -s 172.20.15.122 -axfr -json | jq -c .
```

Um AXFR real (zona de teste em loopback), com as linhas `dns` do meio abreviadas:

```
{"argv":["-d","lab.test","-s","127.0.0.1:5399","-axfr","-json"],"kind":"begin","start":"2026-07-26T21:54:36Z","tool":"dnsenum","v":1}
{"detail":"9 registros transferidos da zona lab.test","ftype":"axfr","host":"127.0.0.1","kind":"finding","port":5399,"sev":"high","title":"AXFR permitido em 127.0.0.1:5399","tool":"dnsenum"}
{"kind":"dns","name":"lab.test","tool":"dnsenum","ttl":3600,"type":"NS","value":"ns1.lab.test."}
{"kind":"dns","name":"www.lab.test","tool":"dnsenum","ttl":60,"type":"A","value":"127.0.0.2"}
{"kind":"log","lvl":"warn","msg":"AXFR em 127.0.0.1:53 falhou: dial tcp 127.0.0.1:53: connect: connection refused","tool":"dnsenum"}
{"count":10,"dur_ms":1,"kind":"end","ok":true,"tool":"dnsenum"}
```

| kind | quando |
|---|---|
| `begin` / `end` | sempre a primeira e a última linha, inclusive em erro e em Ctrl+C |
| `dns` | um por registro (`name`, `type`, `value`, `ttl`), no mesmo instante da linha de texto |
| `finding` | `ftype:"axfr"`, `sev:"high"` quando um NS aceita a transferência de zona |
| `log` | diagnóstico que em texto sairia como linha `;;` (erro de consulta, wildcard, AXFR recusado) |

`end` traz `ok:false` quando **nenhuma** consulta foi respondida (servidor inalcançável ≠
zona vazia), quando o processo foi interrompido por sinal ou em erro fatal. Erro de uso e
`-h` continuam em texto puro no stderr, sem NDJSON. O contrato completo está em
[`../EVENTOS.md`](../EVENTOS.md).

Só nesse modo a linha pronta do `-ctf-host` deixa de ser impressa — os nomes já saem como
eventos `dns`.

## Complementaridade

`dnsenum` acha nome que **existe no DNS**. [`vhostfuzz`](../vhostfuzz) acha vhost que
**o servidor web atende** mas que não está no DNS. Em CTF os dois são necessários: o
segundo é o caso mais comum.
