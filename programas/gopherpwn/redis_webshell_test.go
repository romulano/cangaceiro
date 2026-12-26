package main

import (
	"strings"
	"testing"
)

func TestRedisWebshellSemBarra(t *testing.T) {
	// -outfile sem "/" nao pode panicar: dir vira "." e o arquivo e o caminho inteiro.
	got := redisWebshell("rs.php", "c")
	if !strings.Contains(got, "config set dir .;") {
		t.Errorf(`esperado dir ".", saida: %q`, got)
	}
	if !strings.Contains(got, "config set dbfilename rs.php") {
		t.Errorf(`esperado dbfilename "rs.php", saida: %q`, got)
	}
}

func TestRedisWebshellComBarra(t *testing.T) {
	got := redisWebshell("/var/www/html/rs.php", "c")
	if !strings.Contains(got, "config set dir /var/www/html;") {
		t.Errorf(`esperado dir "/var/www/html", saida: %q`, got)
	}
	if !strings.Contains(got, "config set dbfilename rs.php") {
		t.Errorf(`esperado dbfilename "rs.php", saida: %q`, got)
	}
}
