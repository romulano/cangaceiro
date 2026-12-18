package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
)

const version = "1.0"

type Candidato struct {
	CVE     string
	Produto string
	Sev     string
	Titulo  string
	Detalhe string
	Origem  string
	Ransom  bool
}

func usage() {
	fmt.Fprintf(os.Stderr, `cvecheck %s — casa banners de serviço contra CVE de exploração confirmada (CISA KEV)

Enriquece o recon: dado um banner (produto + versão), aponta CVE do catálogo
CISA KEV — a lista oficial de CVE EXPLORADA no mundo real. NÃO baixa nem roda
PoC: imprime o link de busca de exploit; avaliar e executar é decisão sua.

USO
  cvecheck -banner "Apache httpd 2.4.49" [-banner ...]
  portscan -sV -json <alvo> | cvecheck -json      # lê os banners do -sV no stdin

OPÇÕES
  -banner <txt>   banner de serviço a checar (repetível)
  -json           emite/lê NDJSON (contrato de ../EVENTOS.md)
  -online         além do KEV, consulta o NVD (precisa de internet; tem rate-limit)
  -min <n>        no KEV, no máximo n CVE(s) por banner                 (padrão: 8)
  -h, --help      esta ajuda

FONTES (de tipos independentes, não sete espelhos do mesmo registro)
  CISA KEV   embutido, offline — responde "é explorada no mundo real?"
  NVD        com -online — responde "existe e afeta qual faixa de versão?"

SAÍDA
  texto por padrão; com -json, um finding ftype=cve-kev (ou cve-nvd) por CVE.
  Cada achado traz o link de busca de exploit (ExploitDB, GitHub) — não o PoC.
`, version)
}

func main() {
	var (
		banners []string
		online  bool
		maxKEV  = 8
	)
	argv := os.Args[1:]
	for i := 0; i < len(argv); i++ {
		switch a := argv[i]; a {
		case "-h", "--help":
			usage()
			return
		case "-json", "--json":
			jsonOut = true
		case "-online":
			online = true
		case "-banner":
			if i+1 >= len(argv) {
				fmt.Fprintln(os.Stderr, "cvecheck: -banner exige um valor")
				os.Exit(2)
			}
			i++
			banners = append(banners, argv[i])
		case "-min":
			if i+1 >= len(argv) {
				fmt.Fprintln(os.Stderr, "cvecheck: -min exige um valor")
				os.Exit(2)
			}
			i++
			fmt.Sscanf(argv[i], "%d", &maxKEV)
		default:
			fmt.Fprintf(os.Stderr, "cvecheck: opção desconhecida: %s\n", a)
			usage()
			os.Exit(2)
		}
	}

	jsonBegin(os.Args[1:])

	kev, err := carregarKEV()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cvecheck: catálogo KEV embutido ilegível: %v\n", err)
		jsonEnd(false, "kev embutido ilegível")
		os.Exit(1)
	}

	var alvos []alvo
	if len(banners) > 0 {
		for _, b := range banners {
			alvos = append(alvos, alvo{banner: b})
		}
	} else {
		alvos = lerStdin()
	}
	if len(alvos) == 0 {
		if !jsonOut {
			fmt.Fprintln(os.Stderr, "cvecheck: nenhum banner (use -banner ou canalize um portscan -sV -json)")
		}
		jsonEnd(true, "")
		return
	}

	total := 0
	for _, al := range alvos {
		cands := checar(kev, al.banner, online, maxKEV)
		total += len(cands)
		for _, c := range cands {
			reportar(al, c)
		}
		if !jsonOut && len(cands) == 0 {
			fmt.Printf("· %s — sem CVE conhecida no KEV\n", al.banner)
		}
	}
	if !jsonOut {
		fmt.Printf("\n%d candidato(s) de CVE. Lembre: confirme a VERSÃO antes de concluir; o cvecheck não roda PoC.\n", total)
	}
	jsonEnd(true, "")
}

type alvo struct {
	banner string
	host   string
	port   int
}

func checar(kev *KEV, banner string, online bool, maxKEV int) []Candidato {
	var cands []Candidato
	visto := map[string]bool{}

	hits := kev.Casar(banner)
	if len(hits) > maxKEV {
		hits = hits[:maxKEV]
	}
	distro := pareceBackport(banner)
	for _, m := range hits {
		visto[m.CVE] = true
		det := m.Resumo
		if m.Ransom {
			det = "[associada a campanha de ransomware] " + det
		}
		if distro != "" {
			det = "[banner traz tag de " + distro + ": a correção pode estar BACKPORTADA sem mudar a " +
				"versão — confirme no rastreador de segurança da distro (USN/DSA/errata) pelo sufixo do pacote] " + det
		}
		sev := "high"
		if !m.Forte {
			sev = "med"
			det = "[casamento por fabricante — confirme se é o produto certo] " + det
		}
		cands = append(cands, Candidato{
			CVE: m.CVE, Produto: m.Vendor + " " + m.Product,
			Sev: sev, Titulo: m.Nome, Detalhe: det,
			Origem: "CISA KEV", Ransom: m.Ransom,
		})
	}

	if online {
		for _, c := range consultarNVD(banner) {
			if visto[c.CVE] {
				continue
			}
			visto[c.CVE] = true
			cands = append(cands, c)
		}
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if (cands[i].Origem == "CISA KEV") != (cands[j].Origem == "CISA KEV") {
			return cands[i].Origem == "CISA KEV"
		}
		return cands[i].Ransom && !cands[j].Ransom
	})
	return cands
}

func reportar(al alvo, c Candidato) {
	links := linksExploit(c.CVE)
	if jsonOut {
		f := ev{
			"ftype": "cve-kev", "sev": c.Sev,
			"title":  c.CVE + " — " + c.Produto,
			"detail": fmt.Sprintf("%s [%s] %s | confirme a versão; exploit: %s", c.Titulo, c.Origem, c.Detalhe, strings.Join(links, " ")),
		}
		if c.Origem == "NVD" {
			f["ftype"] = "cve-nvd"
		}
		if al.host != "" {
			f["host"] = al.host
		}
		if al.port > 0 {
			f["port"] = al.port
		}
		emit("finding", f)
		return
	}
	marca := "‼"
	if c.Sev != "high" && c.Sev != "crit" {
		marca = "?"
	}
	fmt.Printf("%s %s  %s  (%s)\n", marca, c.CVE, c.Produto, c.Origem)
	fmt.Printf("    %s\n", c.Titulo)
	if c.Detalhe != "" {
		fmt.Printf("    %s\n", c.Detalhe)
	}
	fmt.Printf("    exploit: %s\n", strings.Join(links, "  "))
}

func linksExploit(cve string) []string {
	return []string{
		"https://www.exploit-db.com/search?cve=" + cve,
		"https://github.com/search?q=" + cve + "&type=repositories",
	}
}

func lerStdin() []alvo {
	var out []alvo
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		ev, ok := parseLinha(sc.Bytes())
		if !ok || ev.kind != "port" {
			continue
		}
		banner := strings.TrimSpace(ev.service + " " + ev.banner)
		if banner == "" {
			continue
		}
		out = append(out, alvo{banner: banner, host: ev.host, port: ev.port})
	}
	return out
}

func pareceBackport(banner string) string {
	b := strings.ToLower(banner)
	marcas := []struct{ sub, nome string }{
		{"(ubuntu", "Ubuntu"}, {"ubuntu", "Ubuntu"},
		{"(debian", "Debian"}, {"~dfsg", "Debian"}, {"+deb", "Debian"},
		{"red hat", "Red Hat"}, {".el5", "RHEL/CentOS"}, {".el6", "RHEL/CentOS"}, {".el7", "RHEL/CentOS"}, {".el8", "RHEL/CentOS"}, {".el9", "RHEL/CentOS"}, {".el10", "RHEL/CentOS"},
		{"centos", "CentOS"}, {"(suse", "SUSE"}, {"amzn", "Amazon Linux"},
		{"(alpine", "Alpine"},
	}
	for _, m := range marcas {
		if strings.Contains(b, m.sub) {
			return m.nome
		}
	}
	return ""
}
