package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

type probeCloak struct {
	nome  string
	tipo  string
	monta func(a *app, base, nonce string) sonda
	nota  string
}

var probesCloak = []probeCloak{
	{
		nome: "ponto-e-virgula", tipo: "cloak",
		nota: "a borda separa parâmetros por & e a origem (Rack/Rails/Java) separa também por ;",
		monta: func(a *app, base, nonce string) sonda {
			return sonda{Metodo: "GET", URL: juntarParamCru(base, "utm_content", "1%3Bcallback%3D"+nonce)}
		},
	},
	{
		nome: "e-comercial-codificado", tipo: "cloak",
		nota: "a borda vê um parâmetro só; quem decodifica duas vezes vê dois",
		monta: func(a *app, base, nonce string) sonda {
			return sonda{Metodo: "GET", URL: juntarParamCru(base, "utm_content", "1%2526callback%253D"+nonce)}
		},
	},
	{
		nome: "fat-get", tipo: "param",
		nota: "GET com corpo: a chave é a URL, e a origem pode ler o corpo mesmo assim",
		monta: func(a *app, base, nonce string) sonda {
			return sonda{Metodo: "GET", URL: base, Corpo: []byte("callback=" + nonce + "&utm_content=" + nonce)}
		},
	},
	{
		nome: "metodo-override", tipo: "metodo",
		nota: "a borda guarda a resposta de um GET que a origem processou como POST",
		monta: func(a *app, base, nonce string) sonda {
			return sonda{Metodo: "GET", URL: base,
				Hdrs:  [][2]string{{"X-HTTP-Method-Override", "POST"}, {"X-Http-Method", "POST"}},
				Corpo: []byte("callback=" + nonce)}
		},
	},
}

func (a *app) varrerCloak(ctx context.Context) {
	a.prog("parameter cloaking, fat GET e override de método")
	for _, p := range probesCloak {
		if ctx.Err() != nil || a.pararTudo {
			return
		}
		a.umCloak(ctx, p)
	}
	a.portaNaoChaveada(ctx)
}

func (a *app) umCloak(ctx context.Context, p probeCloak) {
	nonce := a.novoNonce()
	antes, _, err := a.limpa(ctx, a.comBuster(a.o.url, a.cal.ModoBuster, a.novoBuster()), a.o.pin, "antes")
	if err != nil {
		a.aviso(p.nome + ": foto do antes falhou: " + err.Error())
		return
	}
	if ok, _ := contemNonce(antes, nonce); ok {
		return
	}
	b := a.novoBuster()
	base := a.comBuster(a.o.url, a.cal.ModoBuster, b)
	s := p.monta(a, base, nonce)
	s.IP = a.o.pin
	inj, err := a.cli.fazer(ctx, s)
	if err != nil {
		a.aviso(p.nome + ": injeção falhou: " + err.Error())
		return
	}
	refl, onde := contemNonce(inj, nonce)
	ll := a.lerLimpo(ctx, base, nonce)
	reads, hits, ips := ll.reads, ll.hits, ll.ips
	persistiu := hits > 0

	e := evt{"input": p.nome, "tipo": p.tipo, "nonce": nonce, "buster": b,
		"refletido": refl, "persistiu": persistiu, "reads": reads, "reads_hit": hits}
	if onde != "" {
		e["onde"] = onde
	}
	if len(ips) > 0 {
		e["ips"] = ips
	}
	emit("unkeyed", e)

	if persistiu {
		a.finding("param-cloaking", "med", "entrada escondida guardada no cache: "+p.nome,
			fmt.Sprintf("%s. O nonce %s entrou pela variante e voltou em %d de %d leituras limpas da URL BASE %s, "+
				"que não carrega o parâmetro escondido, %s.", p.nota, nonce, hits, reads, base, a.provaEstado(ll)), base,
			[]string{
				fmt.Sprintf("curl -s -D- -o /dev/null '%s'", s.URL),
				fmt.Sprintf("curl -s '%s' | grep -F '%s'", base, nonce),
			})
		return
	}
	if refl && a.o.verbose {
		a.prog(p.nome + ": refletido em " + onde + ", não persistiu — isto não é achado")
	}
}

func (a *app) portaNaoChaveada(ctx context.Context) {
	u, err := url.Parse(a.o.url)
	if err != nil {
		return
	}
	porta := "1337"
	hostPorta := semPorta(u.Host) + ":" + porta
	antes, _, err := a.limpa(ctx, a.comBuster(a.o.url, a.cal.ModoBuster, a.novoBuster()), a.o.pin, "antes")
	if err != nil {
		return
	}
	b := a.novoBuster()
	base := a.comBuster(a.o.url, a.cal.ModoBuster, b)
	marca := semPorta(u.Host) + ":" + porta
	if strings.Contains(string(antes.Corpo), marca) {
		return
	}
	inj, err := a.cli.fazer(ctx, sonda{Metodo: "GET", URL: base, Host: hostPorta, IP: a.o.pin})
	if err != nil {
		a.aviso("porta não-chaveada: " + err.Error())
		return
	}
	refl := strings.Contains(string(inj.Corpo), marca) || strings.Contains(inj.Hdr.Get("Location"), marca)
	reads, hits := 0, 0
	var ips []string
	if refl {
		reads, hits, ips = a.lerLimpoMarca(ctx, base, marca)
	}
	e := evt{"input": "Host:porta", "tipo": "porta", "nonce": marca, "buster": b,
		"refletido": refl, "persistiu": hits > 0, "reads": reads, "reads_hit": hits}
	if len(ips) > 0 {
		e["ips"] = ips
	}
	emit("unkeyed", e)
	if hits > 0 {
		a.finding("cache-envenenado", "high", "a porta do Host não entra na chave e é guardada",
			fmt.Sprintf("Host: %s produziu %s dentro da resposta, e a resposta guardada foi devolvida a %d de %d leituras limpas "+
				"que mandaram o Host correto. É o vetor clássico de link absoluto apontando para uma porta que não é a do serviço.",
				hostPorta, marca, hits, reads), base,
			[]string{fmt.Sprintf("curl -s -D- -o /dev/null -H 'Host: %s' '%s'", hostPorta, base),
				fmt.Sprintf("curl -s '%s' | grep -F '%s'", base, marca)})
	} else if refl && a.o.verbose {
		a.prog("porta refletida no corpo e não persistiu — isto não é achado")
	}
}

func (a *app) lerLimpoMarca(ctx context.Context, u, marca string) (reads, hits int, ips []string) {
	alvos := a.ips
	if a.o.pin != "" {
		alvos = []string{a.o.pin}
	}
	if len(alvos) == 0 {
		alvos = []string{""}
	}
	n := a.o.reads
	vistos := map[string]bool{}
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		ip := alvos[i%len(alvos)]
		r, _, err := a.limpa(ctx, u, ip, "limpa")
		if err != nil {
			continue
		}
		reads++
		if ip != "" && !vistos[ip] {
			vistos[ip] = true
			ips = append(ips, ip)
		}
		if strings.Contains(string(r.Corpo), marca) || strings.Contains(r.Hdr.Get("Location"), marca) {
			hits++
		}
	}
	return
}

func juntarParamCru(u, k, v string) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + k + "=" + v
}

func juntarParam(u, k, v string) string {
	return juntarParamCru(u, k, url.QueryEscape(v))
}
