package main

import "fmt"

var portasListener = map[int]bool{
	1111: true, 1234: true, 1235: true, 1337: true, 2323: true, 4242: true,
	4443: true, 4444: true, 4445: true, 4446: true, 5555: true, 6666: true,
	6969: true, 7777: true, 9001: true, 9002: true, 9003: true, 9999: true,
	12345: true, 13337: true, 31337: true, 54321: true,
}

var servicos = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 69: "tftp",
	80: "http", 88: "kerberos-sec", 110: "pop3", 111: "rpcbind", 135: "msrpc",
	139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "microsoft-ds",
	464: "kpasswd5", 465: "smtps", 512: "exec", 513: "login", 514: "shell",
	548: "afp", 587: "submission", 593: "ncacn_http", 631: "ipp", 636: "ldapssl",
	873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1099: "rmiregistry",
	1433: "ms-sql-s", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker",
	2376: "docker-s", 2379: "etcd", 3000: "http-alt", 3128: "squid-http",
	3268: "globalcatLDAP", 3269: "globalcatLDAPssl", 3306: "mysql", 3389: "ms-wbt-server",
	4369: "epmd", 5000: "upnp", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 5985: "wsman", 5986: "wsmans", 6379: "redis", 6443: "kube-apiserver",
	8000: "http-alt", 8008: "http-alt", 8009: "ajp13", 8080: "http-proxy",
	8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "cslistener",
	9090: "http-alt", 9200: "elasticsearch", 9389: "adws", 10000: "snet-sensor-mgmt",
	11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongod", 47001: "winrm-http",
}

type parecer struct {
	nivel   string
	servico string
	motivo  string
	parecer string
}

func classificar(r resposta) parecer {
	if portasListener[r.porta] {
		return parecer{nivel: "provavel",
			motivo:  fmt.Sprintf("%d é porta clássica de listener/bind shell e não tem serviço conhecido", r.porta),
			parecer: "PROVÁVEL listener nc (porta clássica de shell)"}
	}
	if nome, ok := servicos[r.porta]; ok {
		return parecer{nivel: "servico", servico: nome, parecer: "serviço conhecido (" + nome + ")"}
	}
	if r.ttl > 64 && r.ttl <= 128 && r.porta >= 49152 {
		return parecer{nivel: "servico", parecer: "faixa dinâmica do RPC do Windows"}
	}
	return parecer{nivel: "possivel",
		motivo:  fmt.Sprintf("nenhum serviço conhecido costuma usar a porta %d", r.porta),
		parecer: "possível listener nc (porta sem serviço conhecido)"}
}

func soPeloTTL(ttl int) string {
	switch {
	case ttl <= 64:
		return "provável Linux/Unix"
	case ttl <= 128:
		return "provável Windows"
	default:
		return "provável equipamento de rede"
	}
}
