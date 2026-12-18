# s3cli — cliente S3 com SigV4 sem dependências, que substitui aws s3/mc ao usar credenciais temporárias colhidas do IMDS

Substitui `aws s3` / `aws s3api` / `mc` quando o host não tem awscli, boto3
nem mc — situação normal num jump box ou depois de colher credenciais
temporárias de um IMDS via SSRF.

Fala S3 puro (AWS e compatíveis: MinIO, Ceph, Wasabi) e assina com
AWS Signature V4. Funciona com credenciais estáticas ou temporárias
(AccessKey + SecretKey + SessionToken).
