# s3cli — cliente S3 com SigV4 sem dependências, que substitui aws s3/mc ao usar credenciais temporárias colhidas do IMDS

Substitui `aws s3` / `aws s3api` / `mc` quando o host não tem awscli, boto3
nem mc — situação normal num jump box ou depois de colher credenciais
temporárias de um IMDS via SSRF.

Fala S3 puro (AWS e compatíveis: MinIO, Ceph, Wasabi) e assina com
AWS Signature V4. Funciona com credenciais estáticas ou temporárias
(AccessKey + SecretKey + SessionToken).

## Uso

```bash
s3cli [opções] ls                       # lista os buckets da conta
s3cli [opções] ls <bucket>[/prefixo]    # lista objetos (-delimiter / para "pastas")
s3cli [opções] get <bucket>/<chave>     # baixa (stdout ou -o arquivo)
s3cli [opções] put <bucket>/<chave> -f <arquivo>   # envia
s3cli [opções] whoami                   # sts:GetCallerIdentity — de quem é a credencial
```

Credenciais por `-key`/`-secret`/`-token` ou pelas variáveis `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` e `AWS_SESSION_TOKEN`. `-endpoint` aponta MinIO/Ceph,
`-region` a região e `-json` emite NDJSON.
