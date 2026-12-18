package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudDetectaExigeTodasAsMarcas(t *testing.T) {
	if detecta("só tem AccessKeyId aqui", []string{"AccessKeyId", "SecretAccessKey"}) {
		t.Fatal("detecta não pode disparar com uma marca de duas — é o que evita falso positivo")
	}
	if !detecta(`{"AccessKeyId":"AKIA","SecretAccessKey":"x","Token":"y"}`,
		[]string{"AccessKeyId", "SecretAccessKey", "Token"}) {
		t.Fatal("detecta devia disparar com todas as marcas presentes")
	}
}

func TestCloudFlagaCredenciaisIAM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Code":"Success","AccessKeyId":"ASIAX","SecretAccessKey":"s3cr3t","Token":"tok"}`)
	}))
	defer srv.Close()
	o := &options{url: srv.URL + "/fetch?u=URL", method: "GET", timeout: 5 * time.Second}
	s := &scanner{o: o, client: srv.Client()}
	s.varrerCloud(context.Background())
	found := false
	for _, h := range s.hits {
		if strings.Contains(h.Snippet, "AccessKeyId") {
			found = true
		}
	}
	if !found {
		t.Fatalf("varrerCloud não achou as credenciais servidas pelo SSRF fake: %d hit(s)", len(s.hits))
	}
}
