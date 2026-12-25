package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestBateuHeaderCanario(t *testing.T) {
	pl := cargaCRLF{enc: "x", hdr: "X-Crlf-abcd", val: "inj123456"}
	h := http.Header{}
	h.Set("X-Crlf-abcd", "inj123456")
	if onde := bateu(h, pl); onde == "" {
		t.Error("devia casar o header canário")
	}
}

func TestBateuNaoConfundeReflexao(t *testing.T) {
	// O valor canário aparece no Location (reflexão), mas o header canário NÃO
	// foi criado: não é CRLF. Tem que dar negativo.
	pl := cargaCRLF{enc: "x", hdr: "X-Crlf-abcd", val: "inj123456"}
	h := http.Header{}
	h.Set("Location", "https://alvo/next?u=crlftestinj123456X-Crlf-abcd:inj123456")
	if onde := bateu(h, pl); onde != "" {
		t.Errorf("falso positivo: reflexão em Location não é CRLF (%s)", onde)
	}
}

func TestBateuSetCookie(t *testing.T) {
	pl := cargaCRLF{enc: "x", cookie: "crlfabc", val: "injxyz"}
	h := http.Header{}
	h.Add("Set-Cookie", "crlfabc=injxyz; path=/")
	if onde := bateu(h, pl); onde == "" {
		t.Error("devia casar o Set-Cookie canário")
	}
	// mesmo cookie refletido em Location não conta para a família set-cookie
	h2 := http.Header{}
	h2.Set("Location", "/x?c=crlfabc=injxyz")
	if onde := bateu(h2, pl); onde != "" {
		t.Errorf("falso positivo set-cookie via Location (%s)", onde)
	}
	// regressão: payload refletido no VALOR de outro Set-Cookie (nome != canário) não é injeção
	h3 := http.Header{}
	h3.Add("Set-Cookie", "theme=crlfabc=injxyz; Path=/")
	if onde := bateu(h3, pl); onde != "" {
		t.Errorf("falso positivo: reflexão no valor de outro cookie (%s)", onde)
	}
	h4 := http.Header{}
	h4.Add("Set-Cookie", "ultima_url=/p?x=crlfabc; Path=/")
	if onde := bateu(h4, pl); onde != "" {
		t.Errorf("falso positivo: canário refletido em valor de cookie de rastreio (%s)", onde)
	}
}

func TestCruComParamPreserva(t *testing.T) {
	base, _ := url.Parse("https://alvo/p?a=1&b=2")
	got := cruComParam(base, "a", "crlftest%0d%0aX")
	if !strings.Contains(got, "a=crlftest%0d%0aX") {
		t.Errorf("valor cru não preservado: %s", got)
	}
	if !strings.Contains(got, "b=2") {
		t.Errorf("outro parâmetro perdido: %s", got)
	}
}

func TestPayloadsCRLFFamilias(t *testing.T) {
	ps := payloadsCRLF()
	var h, c int
	for _, p := range ps {
		if p.hdr != "" {
			h++
		}
		if p.cookie != "" {
			c++
		}
	}
	if h < 3 || c < 3 {
		t.Errorf("esperava ambas as famílias; header=%d cookie=%d", h, c)
	}
}
