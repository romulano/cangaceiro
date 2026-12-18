package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const versao = "mongoprobe 1.0"

var (
	fUser    = flag.String("u", "", "usuário")
	fPass    = flag.String("p", "", "senha")
	fAuthDB  = flag.String("authdb", "admin", "base de autenticação")
	fDB      = flag.String("db", "", "restringe a esta base (padrão: todas as visíveis)")
	fColl    = flag.String("c", "", "restringe a esta coleção")
	fRecon   = flag.Bool("recon", false, "lista bases, coleções e contagens (padrão quando nada é pedido)")
	fDump    = flag.Bool("dump", false, "despeja os documentos")
	fLimit   = flag.Int("limit", 100, "máximo de documentos por coleção no -dump (0 = sem limite)")
	fOut     = flag.String("o", "", "diretório onde gravar um .json por coleção (-dump)")
	fJSON    = flag.Bool("json", false, "emite NDJSON de eventos em stdout (contrato de EVENTOS.md)")
	fTimeout = flag.Duration("timeout", 15*time.Second, "timeout por operação")
	fQuiet   = flag.Bool("q", false, "menos ruído no stderr")
)

func uso() {
	w := flag.CommandLine.Output()
	fmt.Fprintf(w, "%s — cliente MongoDB (substituto de mongosh/mongo) para enumeração em CTF\n\n", versao)
	fmt.Fprintf(w, "USO\n  mongoprobe <host[:porta]> [opções]\n\n")
	fmt.Fprintf(w, "Sem -u/-p tenta acesso ANÔNIMO, que é o achado mais comum: base sem\n")
	fmt.Fprintf(w, "autenticação exposta na rede. Com credencial, valida e enumera.\n\n")
	fmt.Fprintf(w, "OPÇÕES\n")
	flag.PrintDefaults()
	fmt.Fprintf(w, "\nEXEMPLOS\n")
	fmt.Fprintf(w, "  # a base aceita conexão anônima? o que ela tem?\n")
	fmt.Fprintf(w, "  mongoprobe 172.20.13.194 -recon\n\n")
	fmt.Fprintf(w, "  # credencial encontrada num .env: valida e despeja tudo em loot/\n")
	fmt.Fprintf(w, "  mongoprobe 172.20.13.194 -u marina -p 'senha' -authdb discoveryportal \\\n")
	fmt.Fprintf(w, "      -dump -o trainer-04/loot/mongo\n\n")
	fmt.Fprintf(w, "  # uma coleção só, em NDJSON, para o ctfmotor consumir\n")
	fmt.Fprintf(w, "  mongoprobe 172.20.13.194 -u marina -p 'senha' -db discoveryportal -c users -dump -json\n")
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "mongoprobe: "+f+"\n", a...)
	end(false, fmt.Sprintf(f, a...))
	os.Exit(1)
}

func logf(f string, a ...any) {
	if !*fQuiet {
		fmt.Fprintf(os.Stderr, f+"\n", a...)
	}
}

func evento(kind string, kv map[string]any) {
	if !*fJSON {
		return
	}
	kv["kind"] = kind
	kv["tool"] = "mongoprobe"
	if kind != "begin" && kind != "end" && kind != "log" {
		nEventos++
	}
	b, _ := json.Marshal(kv)
	fmt.Println(string(b))
}

var (
	nEventos int
	inicio   = time.Now()
)

func begin() {
	evento("begin", map[string]any{"v": 1, "argv": os.Args[1:],
		"start": inicio.UTC().Format(time.RFC3339)})
}

func end(ok bool, erro string) {
	kv := map[string]any{"ok": ok, "count": nEventos,
		"dur_ms": int(time.Since(inicio).Milliseconds())}
	if erro != "" {
		kv["err"] = erro
	}
	evento("end", kv)
}

func main() {
	flag.Usage = uso

	args := os.Args[1:]
	alvo := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		alvo, args = args[0], args[1:]
	}
	flag.CommandLine.Parse(args)
	if alvo == "" {
		if flag.NArg() != 1 {
			uso()
			os.Exit(2)
		}
		alvo = flag.Arg(0)
	} else if flag.NArg() != 0 {
		die("alvo informado duas vezes: %q e %q", alvo, flag.Arg(0))
	}
	if !strings.Contains(alvo, ":") {
		alvo += ":27017"
	}
	if !*fDump {
		*fRecon = true
	}

	begin()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	k, mech, err := conectar(ctx, alvo)
	if err != nil {
		die("%v", err)
	}
	defer k.Close()

	host, porta := hostPorta(alvo)
	if *fUser == "" {
		logf("[+] %s aceita conexão ANÔNIMA", alvo)
	} else {
		logf("[+] credencial válida para %s (%s)", *fUser, mech)
		evento("cred", map[string]any{
			"user": *fUser, "secret": *fPass, "type": "password",
			"valid": true, "host": host, "port": porta, "servico": "mongodb",
		})
	}

	bases, err := listarBases(k)
	if *fUser == "" {
		switch {
		case err == nil:
			evento("finding", map[string]any{
				"ftype": "mongo-unauth", "sev": "high",
				"title": "MongoDB sem autenticação em " + alvo,
				"detail": "comando administrativo aceito SEM credencial; " +
					"enumere as bases e despeje o conteúdo",
				"host": host, "port": porta,
				"cmds": []string{"mongoprobe " + alvo + " -dump"},
			})
		case authNecessaria(err):
			logf("[i] a base exige autenticação — porta exposta, conteúdo não")
			evento("finding", map[string]any{
				"ftype": "mongo-auth-exigida", "sev": "med",
				"title": "MongoDB exposto exigindo autenticação em " + alvo,
				"detail": "a porta está alcançável e o handshake completa, mas todo comando " +
					"exige credencial. Procure a credencial em arquivo de configuração exposto " +
					"(.env, .env.internal) e volte com -u/-p",
				"host": host, "port": porta,
				"cmds": []string{"mongoprobe " + alvo + " -u <user> -p <senha> -dump"},
			})
		}
	}
	if err != nil {
		if *fUser == "" && authNecessaria(err) {
			end(true, "")
			return
		}
		die("listar bases: %v", err)
	}
	if *fDB != "" {
		bases = []string{*fDB}
	}

	total := 0
	for _, db := range bases {
		colls, err := listarColecoes(k, db)
		if err != nil {
			logf("[-] %s: %v", db, err)
			continue
		}
		if *fColl != "" {
			colls = filtrar(colls, *fColl)
		}
		if len(colls) == 0 {
			continue
		}
		logf("\n== base %s (%d coleção(ões))", db, len(colls))
		for _, c := range colls {
			n, err := contar(k, db, c)
			if err != nil {
				logf("   %-28s erro: %v", c, err)
				continue
			}
			logf("   %-28s %d documento(s)", c, n)
			evento("loot", map[string]any{
				"key": db + "." + c, "path": "", "preview": fmt.Sprintf("%d documento(s)", n),
			})
			if !*fDump {
				continue
			}
			docs, err := achar(k, db, c, *fLimit)
			if err != nil {
				logf("   %-28s dump falhou: %v", c, err)
				continue
			}
			total += len(docs)
			emitir(db, c, docs)
		}
	}
	if *fDump {
		logf("\n[+] %d documento(s) despejado(s)", total)
	}
	end(true, "")
}

func conectar(ctx context.Context, alvo string) (*conn, string, error) {
	if *fUser == "" {
		k, err := dial(ctx, alvo, *fTimeout)
		if err != nil {
			return nil, "", err
		}
		if _, err := k.cmd(D{{"hello", int32(1)}, {"$db", "admin"}}); err != nil {
			k.Close()
			return nil, "", fmt.Errorf("handshake: %w", err)
		}
		return k, "anônimo", nil
	}
	return autenticar(ctx, alvo, *fAuthDB, *fUser, *fPass, *fTimeout)
}

func listarBases(k *conn) ([]string, error) {
	m, err := k.cmd(D{{"listDatabases", int32(1)}, {"nameOnly", true}, {"$db", "admin"}})
	if err != nil {
		return nil, err
	}
	if !okOf(m) {
		if *fAuthDB != "" && *fUser != "" {
			logf("[!] sem permissão para listar bases (%s); seguindo com %s", errOf(m), *fAuthDB)
			return []string{*fAuthDB}, nil
		}
		return nil, fmt.Errorf("%s", errOf(m))
	}
	var out []string
	if arr, ok := m["databases"].([]any); ok {
		for _, it := range arr {
			if d, ok := it.(map[string]any); ok {
				if n, ok := d["name"].(string); ok {
					out = append(out, n)
				}
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func listarColecoes(k *conn, db string) ([]string, error) {
	m, err := k.cmd(D{{"listCollections", int32(1)}, {"nameOnly", true}, {"$db", db}})
	if err != nil {
		return nil, err
	}
	if !okOf(m) {
		return nil, fmt.Errorf("%s", errOf(m))
	}
	var out []string
	if cur, ok := m["cursor"].(map[string]any); ok {
		if arr, ok := cur["firstBatch"].([]any); ok {
			for _, it := range arr {
				if d, ok := it.(map[string]any); ok {
					if n, ok := d["name"].(string); ok {
						out = append(out, n)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func contar(k *conn, db, coll string) (int64, error) {
	m, err := k.cmd(D{{"count", coll}, {"$db", db}})
	if err != nil {
		return 0, err
	}
	if !okOf(m) {
		return 0, fmt.Errorf("%s", errOf(m))
	}
	switch v := m["n"].(type) {
	case int32:
		return int64(v), nil
	case int64:
		return v, nil
	case float64:
		return int64(v), nil
	}
	return 0, nil
}

func achar(k *conn, db, coll string, limite int) ([]map[string]any, error) {
	cmd := D{{"find", coll}, {"filter", D{}}, {"$db", db}}
	if limite > 0 && limite < 101 {
		cmd = D{{"find", coll}, {"filter", D{}}, {"batchSize", int32(limite)}, {"$db", db}}
	}
	m, err := k.cmd(cmd)
	if err != nil {
		return nil, err
	}
	if !okOf(m) {
		return nil, fmt.Errorf("%s", errOf(m))
	}
	var docs []map[string]any
	cursorID := int64(0)
	colher := func(m map[string]any, campo string) {
		cur, ok := m["cursor"].(map[string]any)
		if !ok {
			return
		}
		switch id := cur["id"].(type) {
		case int64:
			cursorID = id
		case int32:
			cursorID = int64(id)
		}
		if arr, ok := cur[campo].([]any); ok {
			for _, it := range arr {
				if d, ok := it.(map[string]any); ok {
					docs = append(docs, d)
				}
			}
		}
	}
	colher(m, "firstBatch")
	for cursorID != 0 && (limite == 0 || len(docs) < limite) {
		m2, err := k.cmd(D{{"getMore", cursorID}, {"collection", coll}, {"$db", db}})
		if err != nil {
			return docs, err
		}
		if !okOf(m2) {
			return docs, fmt.Errorf("%s", errOf(m2))
		}
		antes := len(docs)
		colher(m2, "nextBatch")
		if len(docs) == antes {
			break
		}
	}
	if limite > 0 && len(docs) > limite {
		docs = docs[:limite]
	}
	return docs, nil
}

func filtrar(xs []string, alvo string) []string {
	var out []string
	for _, x := range xs {
		if x == alvo {
			out = append(out, x)
		}
	}
	return out
}

func limpar(v any) any {
	switch x := v.(type) {
	case binVal:
		return "Binary(" + base64.StdEncoding.EncodeToString(x.data) + ")"
	case map[string]any:
		out := map[string]any{}
		for k, vv := range x {
			out[k] = limpar(vv)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, vv := range x {
			out[i] = limpar(vv)
		}
		return out
	}
	return v
}

func emitir(db, coll string, docs []map[string]any) {
	limpos := make([]any, len(docs))
	for i, d := range docs {
		limpos[i] = limpar(d)
	}

	if *fOut != "" {
		if err := os.MkdirAll(*fOut, 0o755); err != nil {
			logf("[-] criar %s: %v", *fOut, err)
		} else {
			p := filepath.Join(*fOut, db+"."+coll+".json")
			b, _ := json.MarshalIndent(limpos, "", "  ")
			if err := os.WriteFile(p, b, 0o644); err != nil {
				logf("[-] gravar %s: %v", p, err)
			} else {
				logf("   -> %s (%d bytes)", p, len(b))
				evento("loot", map[string]any{
					"path": p, "key": db + "." + coll, "bytes": len(b),
				})
			}
		}
	}

	if *fJSON {
		for _, d := range limpos {
			b, _ := json.Marshal(d)
			evento("loot", map[string]any{
				"key": db + "." + coll, "preview": truncar(string(b), 2000),
			})
		}
		return
	}
	if *fOut == "" {
		for _, d := range limpos {
			b, _ := json.Marshal(d)
			fmt.Println(string(b))
		}
	}
}

func truncar(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func hostPorta(alvo string) (string, int) {
	h, p, ok := strings.Cut(alvo, ":")
	if !ok {
		return alvo, 27017
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return h, 27017
	}
	return h, n
}

func authNecessaria(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "requires authentication") ||
		strings.Contains(s, "unauthorized") ||
		strings.Contains(s, "not authorized") ||
		strings.Contains(s, "authentication failed")
}
