package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

const seededKnowledge = 98 // 0004 (51) + 0005_seed_knowledge_ctf (19) + 0006_seed_knowledge_docker_k8s (14) + 0007_seed_knowledge_docker_k8s_2 (12) + 0008_seed_knowledge_k8s_nodeport (1) + 0012_seed_knowledge_revogacao (1)

func openTestDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := OpenDB(filepath.Join(dir, "cangaceiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestExperiencePersisteNoSQLite(t *testing.T) {
	dir := t.TempDir()
	db := openTestDB(t, dir)
	es, err := OpenExperience(db, "")
	if err != nil {
		t.Fatal(err)
	}
	a := es.Add(Experience{Title: "SSRF para metadata", Category: "SSRF", Tags: []string{"cloud", "ssrf"}, Technique: "t", Enabled: true,
		Examples: []ExperienceExample{{Hypothesis: "h1"}, {Hypothesis: ""}, {Hypothesis: "h2", Evidence: "e2"}}})
	b := es.Add(Experience{Title: "XXE", Source: ExperienceManual, Technique: "x"})
	es.AppendExample(a.ID, ExperienceExample{Hypothesis: "h3"})
	es.Reinforce(a.ID)
	es.SetEnabled(b.ID, true)
	db.Close()

	db = openTestDB(t, dir)
	defer db.Close()
	es2, err := OpenExperience(db, "")
	if err != nil {
		t.Fatal(err)
	}
	if es2.Count() != 2 {
		t.Fatalf("esperava 2 experiências, veio %d", es2.Count())
	}
	got, ok := es2.Get(a.ID)
	if !ok {
		t.Fatal("experiência sumiu")
	}
	if got.Category != "ssrf" || len(got.Tags) != 2 || got.TimesSeen != 3 || !got.Enabled {
		t.Fatalf("campos não persistiram: %+v", got)
	}
	if len(got.Examples) != 3 || got.Examples[0].Hypothesis != "h1" || got.Examples[1].Evidence != "e2" || got.Examples[2].Hypothesis != "h3" {
		t.Fatalf("exemplos fora de ordem ou perdidos: %+v", got.Examples)
	}
	if g, _ := es2.Get(b.ID); !g.Enabled {
		t.Fatal("SetEnabled não persistiu")
	}

	if n := es2.DeleteBySource(ExperienceManual); n != 1 {
		t.Fatalf("DeleteBySource apagou %d", n)
	}
	es2.Delete(a.ID)
	var nEx int
	if err := db.QueryRow(`SELECT COUNT(*) FROM experience_example`).Scan(&nEx); err != nil || nEx != 0 {
		t.Fatalf("exemplos órfãos: %d %v", nEx, err)
	}
	es3, _ := OpenExperience(db, "")
	if es3.Count() != 0 {
		t.Fatalf("apagadas voltaram: %d", es3.Count())
	}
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
	expL := filepath.Join(dir, "experience.jsonl")
	knL := filepath.Join(dir, "knowledge.jsonl")
	os.WriteFile(expL, []byte(`{"id":"e1","title":"B","technique":"t","times_seen":2,"enabled":true,"examples":[{"hypothesis":"h","created":"c"}]}
{"id":"e2","title":"A","technique":"t","enabled":false}
lixo
`), 0o644)
	os.WriteFile(knL, []byte(`{"id":"k1","title":"K","tags":["a","b"],"technique":"t","enabled":true}
{"id":"outro-id","title":"SQL  Injection","technique":"duplicata local da semente","enabled":true}
`), 0o644)

	db := openTestDB(t, dir)
	defer db.Close()
	es, err := OpenExperience(db, expL)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := OpenKnowledge(db, knL)
	if err != nil {
		t.Fatal(err)
	}
	if es.Count() != 2 || ks.Count() != seededKnowledge+1 {
		t.Fatalf("migração incompleta: exp=%d kn=%d", es.Count(), ks.Count())
	}
	if e, _ := es.Get("e1"); e.TimesSeen != 2 || len(e.Examples) != 1 || e.Examples[0].Created != "c" {
		t.Fatalf("experiência migrada errada: %+v", e)
	}
	if k, _ := ks.Get("k1"); len(k.Tags) != 2 {
		t.Fatalf("tags não migraram: %+v", k)
	}
	for _, p := range []string{expL, knL} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s deveria ter sido renomeado", p)
		}
		if _, err := os.Stat(p + ".migrado"); err != nil {
			t.Fatalf("%s.migrado não existe", p)
		}
	}

	if _, ok := ks.Get("outro-id"); ok {
		t.Fatal("padrão local com título já existente na semente não deveria duplicar")
	}

	os.WriteFile(expL, []byte(`{"id":"e9","title":"novo","technique":"t"}`+"\n"), 0o644)
	es2, _ := OpenExperience(db, expL)
	if es2.Count() != 3 {
		t.Fatalf("um jsonl novo deveria ser mesclado ao banco: %d", es2.Count())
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
	want := []string{"0001_create_knowledge_table", "0002_create_experience_table", "0003_create_experience_example_table", "0004_seed_knowledge", "0005_seed_knowledge_ctf", "0006_seed_knowledge_docker_k8s", "0007_seed_knowledge_docker_k8s_2", "0008_seed_knowledge_k8s_nodeport", "0009_create_integration_tables", "0010_integration_live_connections", "0011_integration_conn_mode", "0012_seed_knowledge_revogacao", "0013_create_ponte_servico"}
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
	for _, table := range []string{"knowledge", "experience", "experience_example"} {
		if _, err := db.Exec(`SELECT 1 FROM ` + table + ` LIMIT 1`); err != nil {
			t.Fatalf("tabela %s não existe: %v", table, err)
		}
	}
}
