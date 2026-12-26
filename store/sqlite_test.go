package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

const seededKnowledge = 92 // 0004 (51) + 0005_seed_knowledge_ctf (19) + 0006_seed_knowledge_docker_k8s (14) + 0007_seed_knowledge_docker_k8s_2 (12) + 0008_seed_knowledge_k8s_nodeport (1) + 0012_seed_knowledge_revogacao (1) - 0014_remove_knowledge_hackerone (6)

func openTestDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := OpenDB(filepath.Join(dir, "cangaceiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestKnowledgePersisteNoSQLite(t *testing.T) {
	dir := t.TempDir()
	db := openTestDB(t, dir)
	ks, err := OpenKnowledge(db, "")
	if err != nil {
		t.Fatal(err)
	}
	base := ks.Count()
	k := ks.Add(Knowledge{Title: "IDOR", Category: "Auth", Technique: "troca id", Enabled: true})
	if _, created := ks.AddOrUpdateByTitle(Knowledge{Title: "idor", Tags: []string{"api"}, SourceURL: "https://x"}); created {
		t.Fatal("deveria atualizar pelo título, não criar")
	}
	ks.AddOrUpdateByTitle(Knowledge{Title: "Open redirect", Source: KnowledgeCVE})
	db.Close()

	db = openTestDB(t, dir)
	defer db.Close()
	ks2, err := OpenKnowledge(db, "")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ks2.Get(k.ID)
	if !ok || got.Category != "auth" || got.SourceURL != "https://x" || len(got.Tags) != 1 || !got.Enabled {
		t.Fatalf("conhecimento não persistiu: %+v", got)
	}
	if n := ks2.DeleteBySource(KnowledgeCVE); n != 1 || ks2.Count() != base+1 {
		t.Fatalf("DeleteBySource: n=%d count=%d base=%d", n, ks2.Count(), base)
	}
	ks3, _ := OpenKnowledge(db, "")
	if ks3.Count() != base+1 {
		t.Fatalf("esperava %d após apagar, veio %d", base+1, ks3.Count())
	}
}

func TestMigraJSONLLegado(t *testing.T) {
	dir := t.TempDir()
	knL := filepath.Join(dir, "knowledge.jsonl")
	os.WriteFile(knL, []byte(`{"id":"k1","title":"K","tags":["a","b"],"technique":"t","enabled":true}
{"id":"outro-id","title":"SQL  Injection","technique":"duplicata local da semente","enabled":true}
lixo
`), 0o644)

	db := openTestDB(t, dir)
	defer db.Close()
	ks, err := OpenKnowledge(db, knL)
	if err != nil {
		t.Fatal(err)
	}
	if ks.Count() != seededKnowledge+1 {
		t.Fatalf("migração incompleta: %d", ks.Count())
	}
	if k, _ := ks.Get("k1"); len(k.Tags) != 2 {
		t.Fatalf("tags não migraram: %+v", k)
	}
	if _, err := os.Stat(knL); !os.IsNotExist(err) {
		t.Fatal("o jsonl deveria ter sido renomeado")
	}
	if _, err := os.Stat(knL + ".migrado"); err != nil {
		t.Fatal("o .migrado não existe")
	}
	if _, ok := ks.Get("outro-id"); ok {
		t.Fatal("padrão local com título já existente na semente não deveria duplicar")
	}

	os.WriteFile(knL, []byte(`{"id":"k9","title":"novo","technique":"t"}`+"\n"), 0o644)
	if ks2, _ := OpenKnowledge(db, knL); ks2.Count() != seededKnowledge+2 {
		t.Fatalf("um jsonl novo deveria ser mesclado ao banco: %d", ks2.Count())
	}
}

// Quem ainda tem experiência no banco local não pode perdê-la: ela vira conhecimento.
func TestMigraExperienciaParaConhecimento(t *testing.T) {
	dir := t.TempDir()
	db := openTestDB(t, dir)
	for _, f := range []string{"0002_create_experience_table", "0003_create_experience_example_table"} {
		b, _ := migrationsFS.ReadFile("migrations/" + f + ".sql")
		if _, err := db.Exec(string(b)); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`DELETE FROM migrations WHERE name = '0015_merge_experience_into_knowledge'`,
		`INSERT INTO experience (id, title, category, tags, trigger_text, technique, why, enabled) VALUES ('e1','Bypass','ssrf','["a"]','g','tec','pq',1), ('e2','Só título','','[]','','t2','',0)`,
		`INSERT INTO experience_example (experience_id, pos, hypothesis, why, evidence) VALUES ('e1',0,'h1','w1','TEXTO-DO-ALVO'), ('e1',1,'h2','','')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ks, err := OpenKnowledge(db, "")
	if err != nil {
		t.Fatal(err)
	}
	e1, ok := ks.Get("e1")
	quer := "tec\n\nPor quê: pq\n\n" + tituloCasos + "\n- h1 — w1\n- h2"
	if !ok || e1.Technique != quer || e1.Source != KnowledgeLearned || !e1.Enabled || len(e1.Tags) != 1 {
		t.Fatalf("experiência convertida errada: %+v", e1)
	}
	if e2, _ := ks.Get("e2"); e2.Technique != "t2" || e2.Enabled {
		t.Fatalf("sem porquê nem casos: %+v", e2)
	}
	if _, err := db.Exec(`SELECT 1 FROM experience`); err == nil {
		t.Fatal("a tabela de experiência deveria ter saído")
	}
}

func TestAppendCase(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	ks, _ := OpenKnowledge(db, "")
	k := ks.Add(Knowledge{Title: "X", Technique: "faz", Enabled: true})
	ks.AppendCase(k.ID, "outro\n payload")
	ks.AppendCase(k.ID, "Outro payload")
	ks.AppendCase(k.ID, " ")
	got, ok := ks.AppendCase(k.ID, "terceiro")
	if want := "faz\n\n" + tituloCasos + "\n- outro payload\n- terceiro"; !ok || got.Technique != want {
		t.Fatalf("casos: %q", got.Technique)
	}
	if _, ok := ks.AppendCase("nao-existe", "x"); ok {
		t.Fatal("id inexistente não pode dar certo")
	}
}

func TestMigrationsRodamUmaVezEmOrdem(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	ran, err := Migrate(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(ran) != 0 {
		t.Fatalf("OpenDB já devia ter aplicado tudo, rodou de novo: %v", ran)
	}
	rows, err := db.Query(`SELECT name FROM migrations ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		got = append(got, n)
	}
	want := []string{"0001_create_knowledge_table", "0002_create_experience_table", "0003_create_experience_example_table", "0004_seed_knowledge", "0005_seed_knowledge_ctf", "0006_seed_knowledge_docker_k8s", "0007_seed_knowledge_docker_k8s_2", "0008_seed_knowledge_k8s_nodeport", "0009_create_integration_tables", "0010_integration_live_connections", "0011_integration_conn_mode", "0012_seed_knowledge_revogacao", "0013_create_ponte_servico", "0014_remove_knowledge_hackerone", "0015_merge_experience_into_knowledge", "0016_knowledge_origin"}
	if len(got) != len(want) {
		t.Fatalf("migrations registradas: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ordem errada: %v", got)
		}
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM knowledge WHERE enabled = 1`).Scan(&n); err != nil || n != seededKnowledge {
		t.Fatalf("semente de conhecimento: %d padrões habilitados (%v), esperava %d", n, err, seededKnowledge)
	}
	if _, err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	db.QueryRow(`SELECT COUNT(*) FROM knowledge`).Scan(&n)
	if n != seededKnowledge {
		t.Fatalf("reaplicar migrations duplicou a semente: %d", n)
	}
}
