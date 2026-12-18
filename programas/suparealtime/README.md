# suparealtime — auditoria do canal Realtime de uma instância Supabase

O `supaprobe` mede o que a chave pública alcança pelo PostgREST. Ele não vê o
Realtime — e o Realtime é um canal separado, com autorização separada. Um projeto
pode ter RLS impecável nas tabelas e ainda assim entregar cada `INSERT` a todo
assinante conectado, se a replicação estiver publicada sem política. O front-end
esconde isso porque filtra no navegador: quando o filtro roda no cliente, o dado
já chegou na máquina de quem não deveria vê-lo.

```bash
suparealtime -u https://<ref>.supabase.co -k sb_publishable_... -tabela messages -evento INSERT
suparealtime -u https://<ref>.supabase.co -k eyJ... -bearer $JWT -tabela profiles -redigir
```

## O experimento, não o scanner

A ferramenta sozinha não conclui nada — ela escuta. A conclusão vem do
**experimento controlado**, e é assim que ele se monta:

1. identidade **X** assina o canal da tabela suspeita;
2. identidade **Y** provoca uma escrita que **X não pode ler pelo REST**;
3. se o evento chega em X, a RLS não está sendo aplicada no Realtime. É achado, e
   é contínuo — não é uma consulta, é uma torneira.
4. **controle positivo obrigatório:** repetir com uma identidade que *pode* ler.
   Se o evento também não chega, o problema é a instrumentação, não o alvo — e o
   negativo do passo 3 não vale nada.

Sem o passo 4, "não recebi nada" significa apenas "não recebi nada".

## Como ler a saída

| saída | significado |
|---|---|
| `canal NEGADO` | o Realtime aplicou autorização — protegido |
| `Unable to subscribe… Please check Realtime is enabled` | a tabela **não está na publicação**; o experimento não fecha por ela |
| `Subscribed to PostgreSQL` + nenhum evento | inconclusivo até provocar a escrita controlada |
| `Subscribed to PostgreSQL` + evento entregue | conclua com o passo 4: quem recebeu **pode** ler a linha por REST? Se não pode, é achado |

## Freio

Uma conexão, sem reconexão automática, sem laço de join, com teto de tempo
(`-escuta`, padrão 20s). Escutar não gera carga no alvo; o teto existe para não
deixar sessão pendurada em produção. Contra alvo real, usar sempre `-redigir`:
só os nomes das colunas recebidas são impressos, nunca os valores.

## Flags

Ver `suparealtime -h`. As que importam: `-bearer` (o papel que se quer medir),
`-tabela`, `-evento`, `-filtro` (filtro PostgREST do lado do servidor),
`-escuta`, `-redigir`, `-json`.

## 1.1 — o resto do socket: broadcast, presence e canal privado

`postgres_changes` é só um dos três serviços que trafegam no mesmo WebSocket.
Os outros dois quase nunca são auditados, e são os que vêm **abertos por padrão**:
enquanto o projeto não habilita Realtime Authorization (políticas RLS em
`realtime.messages`), qualquer portador da chave publicável entra em **qualquer
tópico**, escuta todo broadcast e todo presence dele, e ainda emite no tópico.

```bash
# entrar no canal de outra pessoa e só escutar (sem replicação)
suparealtime -u https://<ref>.supabase.co -k sb_publishable_... \
             -topico "messages-notify-<uuid da vítima>" -pgc none -escuta 30

# medir se o projeto habilitou Realtime Authorization
suparealtime -u ... -k ... -topico qualquer-coisa -pgc none -privado
#   join negado  -> existe autorização; canal público continua aberto
#   join aceito  -> nem as políticas de canal privado existem

# varrer vários tópicos adivinháveis numa conexão só, procurando gatilho
# de banco que empurre linha via realtime.broadcast_changes
suparealtime -u ... -k ... -pgc none -escuta 40 \
             -topicos "profiles,profiles:<uuid>,db-changes,user-<uuid>"

# assinar fora de public (oráculo de publicação: auth, storage, realtime)
suparealtime -u ... -k ... -pgc '[{"schema":"auth","table":"users","event":"*"}]'
```

Flags novas: `-topico`, `-topicos`, `-intervalo`, `-privado`, `-pgc` (inclusive
`-pgc none`), `-bc-evento`, `-bc-payload`, `-bc-self`, `-track`. Todo quadro de
`broadcast`, `presence_state` e `presence_diff` recebido é impresso, e o
`phx_reply` do join agora sai por inteiro — é nele que o servidor devolve o
`id` da assinatura e o motivo da recusa.

**Heartbeat.** A partir da 1.1 a ferramenta manda `heartbeat` a cada 25s. Sem
isso o servidor derruba o socket perto de 60s e qualquer `-escuta` maior vira
falso negativo silencioso — a versão 1.0 mentia em janelas longas.

**Irmão HTTP do broadcast.** Vale medir também `POST /realtime/v1/api/broadcast`
com só a chave publicável: quando a autorização está desligada, ele injeta
mensagem em qualquer tópico sem nenhuma sessão, e é a prova mais curta de que o
canal é aberto.
