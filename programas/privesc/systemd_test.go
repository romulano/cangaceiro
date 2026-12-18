package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemdSymlinkGantry(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "systemd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	realPy := filepath.Join(base, "python3.12")
	if err := os.WriteFile(realPy, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	symPy := filepath.Join(base, "python")
	if err := os.Symlink(realPy, symPy); err != nil {
		t.Fatal(err)
	}
	svc := "[Unit]\nDescription=x\n\n[Service]\nType=oneshot\nExecStart=" + symPy + " usage_report.py\n"
	if err := os.WriteFile(filepath.Join(dir, "gantry-usage-report.service"), []byte(svc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gantry-usage-report.timer"), []byte("[Timer]\nOnUnitActiveSec=60s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc2 := "[Service]\nUser=nobody\nExecStart=" + symPy + "\n"
	if err := os.WriteFile(filepath.Join(dir, "outra.service"), []byte(svc2), 0o644); err != nil {
		t.Fatal(err)
	}

	orig := dirsUnidades
	dirsUnidades = []string{dir}
	defer func() { dirsUnidades = orig }()

	c := &coletor{}
	c.self = ident{uid: os.Getuid()}
	c.checarSystemd()

	var achado *Achado
	for i := range c.achados {
		if c.achados[i].FType == "privesc-systemd-exec" {
			a := c.achados[i]
			achado = &a
			break
		}
	}
	if achado == nil {
		t.Fatal("checarSystemd não detectou o symlink executado por unidade root (regressão do vetor ctf-10)")
	}
	if achado.Alvo != symPy {
		t.Fatalf("Alvo esperado %q, veio %q", symPy, achado.Alvo)
	}
	if achado.Var != "symlink" {
		t.Fatalf("subcaso esperado symlink, veio %q", achado.Var)
	}
	if achado.Sev != "crit" {
		t.Fatalf("com timer homônimo a sev deve ser crit, veio %q", achado.Sev)
	}
	n := 0
	for _, a := range c.achados {
		if a.FType == "privesc-systemd-exec" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("esperado exatamente 1 achado systemd; veio %d (distrator User=nobody virou falso positivo?)", n)
	}
}

func TestSystemdArquivoGravavel(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "systemd")
	os.MkdirAll(dir, 0o755)

	script := filepath.Join(base, "job.sh")
	os.WriteFile(script, []byte("#!/bin/sh\ntrue\n"), 0o755)

	svc := "[Service]\nExecStart=/bin/sh " + script + "\n"
	os.WriteFile(filepath.Join(dir, "job.service"), []byte(svc), 0o644)

	orig := dirsUnidades
	dirsUnidades = []string{dir}
	defer func() { dirsUnidades = orig }()

	c := &coletor{}
	c.self = ident{uid: os.Getuid()}
	c.checarSystemd()

	found := false
	for _, a := range c.achados {
		if a.FType == "privesc-systemd-exec" && a.Alvo == script {
			found = true
			if a.Var != "gravavel" {
				t.Fatalf("subcaso esperado gravavel, veio %q", a.Var)
			}
			if a.Sev != "high" {
				t.Fatalf("sem timer a sev deve ser high, veio %q", a.Sev)
			}
		}
	}
	if !found {
		t.Fatal("não detectou o script gravável executado por unidade root")
	}
}
