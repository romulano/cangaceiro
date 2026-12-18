package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

func (d *dump) relatorioFinal(base string) {
	if jsonOut {
		d.resumoStderr(base)
		return
	}
	baixados, tent, obtSoltos, obtPack := d.arm.resumo()
	citados := len(d.citados)
	falt := d.arm.faltantes()

	if len(d.refOrdem) > 0 {
		fmt.Printf("\nrefs (%d)\n", len(d.refOrdem))
		nomes := append([]string{}, d.refOrdem...)
		sort.Strings(nomes)
		for _, n := range nomes {
			marca := ""
			if n == d.cal.HeadRef {
				marca = "  ← HEAD"
			}
			fmt.Printf("  %-34s %s%s\n", n, curto(d.refs[n]), marca)
		}
	}
	if len(d.packs) > 0 {
		fmt.Printf("\npackfiles (%d)\n", len(d.packs))
		for _, p := range d.packs {
			crc := ""
			if p.CRCOK+p.CRCFalha > 0 {
				crc = fmt.Sprintf(" · CRC32 do .idx confere em %d/%d", p.CRCOK, p.CRCOK+p.CRCFalha)
			}
			fmt.Printf("  %s  %d objetos%s · %d requisições ao .pack\n",
				p.Nome, p.Objetos(), crc, p.fonte.pedidos())
		}
	}

	fmt.Printf("\nobjetos  : %d citados · %d obtidos (%.1f%%) · %d faltando\n",
		citados, baixados, pct(baixados, citados), len(falt))
	fmt.Printf("           origem: %d soltos de %d tentados · %d de packfile\n", obtSoltos, tent, obtPack)
	if d.arm.provaZlib {
		fmt.Printf("prova    : objeto %s inflou em zlib, cabeçalho \"<tipo> <tam>\\0\" válido e SHA-1 igual ao endereço\n",
			curto(d.arm.provaHash))
	}

	if len(d.commits) > 0 {
		fmt.Printf("\ncommits (%d)\n", len(d.commits))
		for _, c := range d.commitsOrdenados() {
			data := "sem data"
			if !c.Data.IsZero() {
				data = c.Data.Format("2006-01-02")
			}
			fmt.Printf("  %s %s %-26s %-9s %s\n", curto(c.Hash), data, cortar(c.Email, 26), c.Alcance, cortar(c.Msg, 46))
		}
	}
	if len(d.usuarios) > 0 {
		fmt.Printf("\nidentidades (%d)\n", len(d.usuarios))
		emails := make([]string, 0, len(d.usuarios))
		for e := range d.usuarios {
			emails = append(emails, e)
		}
		sort.Strings(emails)
		for _, e := range emails {
			fmt.Printf("  %-34s %s\n", e, d.usuarios[e])
		}
	}

	d.relatorioSegredos()

	if d.op.saida != "" && d.materia > 0 {
		fmt.Printf("\nárvore   : %d arquivos materializados em %s\n", d.materia, filepath.Join(d.op.saida, "arvore"))
		fmt.Printf("           git --git-dir=%s log --all --stat\n", d.op.saida)
	}
	if len(d.submods) > 0 {
		fmt.Printf("\nsubmódulos (%d) — listados, NÃO seguidos (cada um é outro alvo, com outra política)\n", len(d.submods))
		for _, s := range d.submods {
			fmt.Printf("  %s\n", s)
		}
	}
	if len(d.lfs) > 0 {
		fmt.Printf("\nponteiros Git LFS (%d) — o arquivo real não está no repositório\n", len(d.lfs))
		for _, s := range d.lfs {
			fmt.Printf("  %s\n", s)
		}
	}
	if len(d.cifrados) > 0 {
		fmt.Printf("\nblobs cifrados (%d) — git-crypt/PGP: declarados cifrados, não decifrados\n", len(d.cifrados))
		for _, s := range d.cifrados {
			fmt.Printf("  %s\n", s)
		}
	}

	fmt.Printf("\nNÃO TESTADO (a ausência de achado aqui não é ausência de vulnerabilidade)\n")
	for _, s := range d.linhasNaoTestado() {
		fmt.Printf("  - %s\n", s)
	}
	if len(falt) > 0 {
		amostra := make([]string, 0, len(falt))
		for h := range falt {
			amostra = append(amostra, h)
		}
		sort.Strings(amostra)
		fmt.Printf("  - %d objetos citados e não obtidos; amostra:\n", len(falt))
		for i, h := range amostra {
			if i >= 8 {
				fmt.Printf("      … e mais %d\n", len(amostra)-8)
				break
			}
			fmt.Printf("      %s  %s\n", h, falt[h])
		}
	}
	reqs, bytesIn, freadas, rps := d.c.stats()
	fmt.Printf("\ntráfego  : %d requisições · %.1f KB · %.1f req/s · %d respostas 429/503\n",
		reqs, float64(bytesIn)/1024, rps, freadas)
}

func (d *dump) relatorioSegredos() {
	if len(d.segredos) == 0 {
		fmt.Printf("\nsegredos : nenhum casou as regras. Isso NÃO é \"o repositório está limpo\":\n")
		fmt.Printf("           é \"as regras deste detector não casaram nos %d blobs varridos\".\n", len(d.cacheSeg))
		return
	}
	head := d.commitDeHEAD()
	var emHEAD map[string]bool
	if head != nil {
		emHEAD = d.segPorCom[head.Hash]
	}
	chaves := make([]string, 0, len(d.segredos))
	for k := range d.segredos {
		chaves = append(chaves, k)
	}
	sort.Strings(chaves)
	fmt.Printf("\nsegredos (%d)\n", len(chaves))
	for _, k := range chaves {
		ag := d.segredos[k]
		rot := "CRÍTICO"
		if emHEAD[k] {
			rot = "alto   "
		}
		com := "índice"
		quem, data := "", ""
		if ag.primeiro != nil {
			com = curto(ag.primeiro.Hash)
			quem = ag.primeiro.Email
			if !ag.primeiro.Data.IsZero() {
				data = ag.primeiro.Data.Format("2006-01-02")
			}
		}
		fmt.Printf("  %s %s@%s  %s/%s\n", rot, ag.caminho, com, ag.ach.Tipo, ag.ach.Servico)
		if ag.ach.Chave != "" {
			fmt.Printf("          %s = %s   (linha %d)\n", ag.ach.Chave, mascarar(ag.ach.Valor), ag.ach.Linha)
		} else {
			fmt.Printf("          %s   (linha %d)\n", mascarar(ag.ach.Valor), ag.ach.Linha)
		}
		if quem != "" {
			fmt.Printf("          entrou por %s em %s\n", quem, data)
		}
		if rem := d.quemRemoveu(k); len(rem) > 0 {
			fmt.Printf("          REMOVIDO em %s — HEAD está limpo, e por isso só o histórico entrega isto\n",
				strings.Join(rem, ", "))
		}
	}
	fmt.Printf("  valor mascarado de propósito: o íntegro fica no -o local e no -json.\n")
	fmt.Printf("  todo cred sai com valid:false — nada foi autenticado contra ninguém.\n")
}

func (d *dump) linhasNaoTestado() []string {
	out := append([]string{}, d.naoTest...)
	if !d.op.hist {
		out = append(out, "sem -hist: só a árvore de HEAD. O segredo removido no commit seguinte não foi procurado")
	}
	if d.arm.tetoBatido {
		out = append(out, fmt.Sprintf("-max %d atingido: o BFS parou antes de fechar o grafo", d.op.max))
	}
	if d.c.parou() {
		out = append(out, "três 429/503 seguidos: a corrida parou — as respostas obtidas sob rate limit não valem como evidência")
	}
	if len(d.submods) > 0 {
		out = append(out, fmt.Sprintf("%d submódulos listados e não seguidos", len(d.submods)))
	}
	if !d.op.dsstore {
		out = append(out, ".DS_Store não foi buscado (-dsstore)")
	}
	if !d.op.svn {
		out = append(out, ".svn não foi buscado (-svn)")
	}
	if len(out) == 0 {
		out = append(out, "nada além do escopo desta execução")
	}
	return out
}

func (d *dump) resumoStderr(base string) {
	baixados, _, _, _ := d.arm.resumo()
	fmt.Fprintf(stderrW(), "%s: %s — %d objetos, %d commits, %d segredos, %d faltando\n",
		toolName, base, baixados, len(d.commits), len(d.segredos), len(d.arm.faltantes()))
	for _, s := range d.linhasNaoTestado() {
		fmt.Fprintf(stderrW(), "  não testado: %s\n", s)
	}
}

func cortar(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}
