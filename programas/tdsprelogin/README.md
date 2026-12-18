# tdsprelogin — sonda TDS pre-login do SQL Server sem credencial: confirma o serviço, a versão e a política de criptografia

Sonda TDS pre-login de ms-sql-s. Sem credencial, sem escrita, sem brute force. Informa se o serviço é SQL Server, a versão e a política de criptografia. NÃO testa login sa nem xp_cmdshell.

Uso: `tdsprelogin [-port 1433] [-timeout 5s] [-json] host`
