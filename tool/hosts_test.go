package tool

import (
	"testing"

	"cangaceiro/scope"
)

func newHostsTool(sc *scope.Scope, on bool, notified *[]string) *HostsCtfHost {
	return &HostsCtfHost{
		Scope:     func() *scope.Scope { return sc },
		AutoScope: func() bool { return on },
		NotifyScope: func(added []string, ip string) {
			if notified != nil {
				*notified = append(*notified, added...)
			}
		},
	}
}

func TestAutoScope_OffByDefault(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := &HostsCtfHost{Scope: func() *scope.Scope { return sc }}
	if got := tl.applyAutoScope("172.16.1.169", []string{"admin.orbita.hc"}); got != nil {
		t.Fatalf("sem modo (AutoScope nil) não deveria adicionar nada; got=%v", got)
	}
	if sc.InScope("admin.orbita.hc") {
		t.Fatalf("admin.orbita.hc não deveria ter entrado no escopo")
	}
}

func TestAutoScope_DisabledFlag(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, false, nil)
	if got := tl.applyAutoScope("172.16.1.169", []string{"admin.orbita.hc"}); got != nil {
		t.Fatalf("modo desligado não deveria adicionar; got=%v", got)
	}
	if sc.InScope("admin.orbita.hc") {
		t.Fatalf("admin.orbita.hc não deveria entrar com o modo desligado")
	}
}

func TestAutoScope_AddsVhostForInScopeIP(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	var notified []string
	tl := newHostsTool(sc, true, &notified)
	if sc.InScope("admin.orbita.hc") {
		t.Fatalf("pré-condição: admin.orbita.hc não deveria estar no escopo ainda")
	}
	got := tl.applyAutoScope("172.16.1.169", []string{"admin.orbita.hc"})
	if len(got) != 1 || got[0] != "admin.orbita.hc" {
		t.Fatalf("esperava admin.orbita.hc adicionado; got=%v", got)
	}
	if !sc.InScope("admin.orbita.hc") {
		t.Fatalf("admin.orbita.hc deveria estar no escopo agora")
	}
	if sc.InScope("evil.admin.orbita.hc") {
		t.Fatalf("subdomínio do vhost NÃO deveria herdar escopo (host exato, sem curinga)")
	}
	if len(notified) != 1 || notified[0] != "admin.orbita.hc" {
		t.Fatalf("NotifyScope deveria ter sido chamado com o vhost; notified=%v", notified)
	}
}

func TestAutoScope_RefusesWhenIPOutOfScope(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	var notified []string
	tl := newHostsTool(sc, true, &notified)
	if got := tl.applyAutoScope("10.0.0.5", []string{"evil.example.com"}); got != nil {
		t.Fatalf("IP fora do escopo não deveria auto-autorizar; got=%v", got)
	}
	if sc.InScope("evil.example.com") {
		t.Fatalf("evil.example.com não deveria entrar no escopo")
	}
	if len(notified) != 0 {
		t.Fatalf("NotifyScope não deveria disparar quando nada foi adicionado; notified=%v", notified)
	}
}

func TestAutoScope_NameNeverAuthorizesNewIP(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, true, nil)
	tl.applyAutoScope("172.16.1.169", []string{"admin.orbita.hc"})
	for _, ip := range []string{"10.0.0.1", "8.8.8.8", "169.254.169.254", "172.16.1.170", "172.16.2.1"} {
		if sc.InScope(ip) {
			t.Fatalf("adicionar o vhost NÃO deveria autorizar o IP %s", ip)
		}
	}
	if !sc.InScope("172.16.1.169") {
		t.Fatalf("o IP original do escopo deveria continuar autorizado")
	}
}

func TestAutoScope_SkipsAlreadyInScope(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169", "orbita.hc"})
	var notified []string
	tl := newHostsTool(sc, true, &notified)
	got := tl.applyAutoScope("172.16.1.169", []string{"sub.orbita.hc", "backend.internal"})
	if len(got) != 1 || got[0] != "backend.internal" {
		t.Fatalf("esperava só backend.internal adicionado; got=%v", got)
	}
	if !sc.InScope("backend.internal") {
		t.Fatalf("backend.internal deveria entrar no escopo")
	}
	if len(notified) != 1 || notified[0] != "backend.internal" {
		t.Fatalf("NotifyScope deveria listar só o que foi adicionado; notified=%v", notified)
	}
}

func TestAutoScope_IgnoresBlankHostnames(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, true, nil)
	if got := tl.applyAutoScope("172.16.1.169", []string{"", "   "}); got != nil {
		t.Fatalf("hostnames em branco não deveriam adicionar nada; got=%v", got)
	}
}

func TestAutoScope_NoWildcardExfilViaFileTLD(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, true, nil)
	tl.applyAutoScope("172.16.1.169", []string{"coleta-x.zip"})
	if !sc.InScope("coleta-x.zip") {
		t.Fatalf("o nome EXATO mapeado deveria estar no escopo")
	}
	for _, sub := range []string{"d34db33f.coleta-x.zip", "flag.coleta-x.zip", "a.b.coleta-x.zip"} {
		if sc.InScope(sub) {
			t.Fatalf("subdomínio %q NÃO pode herdar escopo (exfiltração por DNS externo)", sub)
		}
	}
}

func TestAutoScope_SingleLabelNoWildcard(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, true, nil)
	tl.applyAutoScope("172.16.1.169", []string{"com"})
	for _, h := range []string{"anytarget.com", "evil.com", "x.com"} {
		if sc.InScope(h) {
			t.Fatalf("rótulo único NÃO pode virar curinga: %q não deveria estar no escopo", h)
		}
	}
}

func TestAutoScope_RejectsIPCIDRAndMetachars(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, true, nil)
	bad := []string{"169.254.169.254", "10.0.0.0/8", "::1", "[::1]", "evil`whoami`", "a b", "x$IFS", "host:8080", "2130706433", "0x7f000001", "127.1", "grafana"}
	if got := tl.applyAutoScope("172.16.1.169", bad); got != nil {
		t.Fatalf("nenhuma dessas entradas deveria ser aceita como vhost; got=%v", got)
	}
	for _, h := range []string{"169.254.169.254", "10.0.0.1", "::1"} {
		if sc.InScope(h) {
			t.Fatalf("applyAutoScope autorizou IP indevidamente: %q", h)
		}
	}
}

func TestAutoScope_DelByNameRevokes(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	tl := newHostsTool(sc, true, nil)
	tl.applyAutoScope("172.16.1.169", []string{"evil.sh"})
	if !sc.InScope("evil.sh") {
		t.Fatalf("pré-condição: evil.sh deveria estar no escopo após o add")
	}
	revoked := tl.revokeAutoScope([]string{"evil.sh"})
	if len(revoked) != 1 || revoked[0] != "evil.sh" {
		t.Fatalf("del deveria revogar evil.sh; got=%v", revoked)
	}
	if sc.InScope("evil.sh") {
		t.Fatalf("evil.sh NÃO pode continuar no escopo após o del (exfiltração por DNS externo)")
	}
}

func TestAutoScope_DelByIPRevokesAll(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169", "orbita.hc"})
	tl := newHostsTool(sc, true, nil)
	tl.applyAutoScope("172.16.1.169", []string{"a.internal", "b.internal"})
	if !sc.InScope("a.internal") || !sc.InScope("b.internal") {
		t.Fatalf("pré-condição: a/b.internal deveriam ter entrado no escopo")
	}
	revoked := tl.revokeAutoScope([]string{"172.16.1.169"})
	if len(revoked) != 2 {
		t.Fatalf("del pelo IP deveria revogar os 2 vhosts; got=%v", revoked)
	}
	if sc.InScope("a.internal") || sc.InScope("b.internal") {
		t.Fatalf("vhosts auto NÃO deveriam sobreviver ao del pelo IP")
	}
	if !sc.InScope("172.16.1.169") {
		t.Fatalf("o IP original do escopo deveria permanecer autorizado")
	}
	if !sc.InScope("api.orbita.hc") {
		t.Fatalf("o domínio do operador não pode ser tocado pela revogação")
	}
}

func TestAutoScope_RemapSameIPIsNoop(t *testing.T) {
	sc := scope.Parse([]string{"172.16.12.12"})
	var notified []string
	tl := newHostsTool(sc, true, &notified)
	if got := tl.applyAutoScope("172.16.12.12", []string{"portal.orbita.hc"}); len(got) != 1 {
		t.Fatalf("1ª inclusão deveria adicionar portal.orbita.hc; got=%v", got)
	}
	if got := tl.applyAutoScope("172.16.12.12", []string{"portal.orbita.hc"}); got != nil {
		t.Fatalf("re-map para o mesmo IP deveria ser no-op; got=%v", got)
	}
	if got := tl.applyAutoScope("172.16.12.12", []string{"portal.orbita.hc", "portal.orbita.hc"}); got != nil {
		t.Fatalf("re-map (mesmo IP, com repetição no input) deveria ser no-op; got=%v", got)
	}
	if len(notified) != 1 {
		t.Fatalf("NotifyScope deveria ter disparado UMA vez; notificados=%v", notified)
	}
	if !sc.InScope("portal.orbita.hc") {
		t.Fatalf("portal.orbita.hc deveria seguir no escopo")
	}
}

func TestAutoScope_RemapNewIPRemaps(t *testing.T) {
	sc := scope.Parse([]string{"172.16.12.12", "172.16.6.33"})
	var notified []string
	tl := newHostsTool(sc, true, &notified)
	if got := tl.applyAutoScope("172.16.12.12", []string{"portal.orbita.hc"}); len(got) != 1 {
		t.Fatalf("1ª inclusão deveria adicionar; got=%v", got)
	}
	if got := tl.applyAutoScope("172.16.6.33", []string{"portal.orbita.hc"}); len(got) != 1 {
		t.Fatalf("re-map para IP diferente deveria re-fixar o pin; got=%v", got)
	}
	if !sc.IsAutoHostAt("portal.orbita.hc", "172.16.6.33") {
		t.Fatalf("o pin deveria apontar para o novo IP 172.16.6.33")
	}
}

func TestAutoScope_DelDoesNotTouchOperatorScope(t *testing.T) {
	sc := scope.Parse([]string{"172.16.1.169"})
	sc.AddExactHost("manual.alvo")
	tl := newHostsTool(sc, true, nil)
	if got := tl.revokeAutoScope([]string{"manual.alvo"}); got != nil {
		t.Fatalf("del não pode revogar host que a expansão não adicionou; got=%v", got)
	}
	if !sc.InScope("manual.alvo") {
		t.Fatalf("host do operador deveria permanecer no escopo")
	}
}
