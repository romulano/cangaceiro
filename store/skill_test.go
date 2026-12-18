package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeSkillName(t *testing.T) {
	cases := map[string]string{
		"Usar Playwright!":          "usar-playwright",
		"  JWT   forge  ":           "jwt-forge",
		"já-ok-123":                 "j-ok-123",
		"UPPER_snake.case":          "upper-snake-case",
		"---leading-and-trailing--": "leading-and-trailing",
	}
	for in, want := range cases {
		if got := SanitizeSkillName(in); got != want {
			t.Errorf("SanitizeSkillName(%q) = %q, quero %q", in, got, want)
		}
	}
}

func TestParseSkillDocFrontmatter(t *testing.T) {
	doc := "---\nname: usar-navegador\ndescription: quando usar o browser\nlicense: MIT\nscope: planner\n---\n\n# Título\n\nCorpo da skill aqui.\n"
	sk := ParseSkillDoc(doc)
	if sk.Name != "usar-navegador" {
		t.Errorf("name = %q", sk.Name)
	}
	if sk.Description != "quando usar o browser" {
		t.Errorf("description = %q", sk.Description)
	}
	if sk.License != "MIT" {
		t.Errorf("license = %q", sk.License)
	}
	if sk.Scope != "planner" {
		t.Errorf("scope = %q", sk.Scope)
	}
	if !strings.Contains(sk.Body, "Corpo da skill aqui.") || strings.Contains(sk.Body, "---") {
		t.Errorf("body não deveria conter o frontmatter: %q", sk.Body)
	}
}

func TestParseSkillDocNoFrontmatter(t *testing.T) {
	doc := "# Minha Skill\n\nFaça isso e aquilo.\n"
	sk := ParseSkillDoc(doc)
	if sk.Name != "Minha Skill" {
		t.Errorf("name do heading = %q", sk.Name)
	}
	if strings.TrimSpace(sk.Description) == "" {
		t.Errorf("description deveria cair no primeiro parágrafo")
	}
	if !strings.HasPrefix(sk.Body, "# Minha Skill") {
		t.Errorf("body = %q", sk.Body)
	}
}

func TestSkillGuidanceByScope(t *testing.T) {
	dir := t.TempDir()
	ss, err := OpenSkills(filepath.Join(dir, "skills.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	w := ss.Add(Skill{Name: "so-worker", Description: "w", Body: "corpo-worker", Scope: SkillWorker})
	p := ss.Add(Skill{Name: "so-planner", Description: "p", Body: "corpo-planner", Scope: SkillPlanner})
	b := ss.Add(Skill{Name: "ambos", Description: "b", Body: "corpo-ambos", Scope: SkillBoth})
	off := ss.Add(Skill{Name: "desligada", Body: "corpo-off", Scope: SkillWorker})

	ss.SetEnabled(w.ID, true)
	ss.SetEnabled(p.ID, true)
	ss.SetEnabled(b.ID, true)
	_ = off

	gw := ss.Guidance("worker")
	if !strings.Contains(gw, "corpo-worker") || !strings.Contains(gw, "corpo-ambos") {
		t.Errorf("guidance worker deveria ter worker+ambos: %q", gw)
	}
	if strings.Contains(gw, "corpo-planner") {
		t.Errorf("guidance worker NÃO deveria ter a de planner: %q", gw)
	}
	if strings.Contains(gw, "corpo-off") {
		t.Errorf("guidance worker NÃO deveria ter a desabilitada: %q", gw)
	}
	gp := ss.Guidance("planner")
	if !strings.Contains(gp, "corpo-planner") || !strings.Contains(gp, "corpo-ambos") {
		t.Errorf("guidance planner deveria ter planner+ambos: %q", gp)
	}
	if strings.Contains(gp, "corpo-worker") {
		t.Errorf("guidance planner NÃO deveria ter a de worker: %q", gp)
	}
}

func TestSkillUniqueName(t *testing.T) {
	dir := t.TempDir()
	ss, _ := OpenSkills(filepath.Join(dir, "skills.jsonl"))
	a := ss.Add(Skill{Name: "dup", Body: "x"})
	b := ss.Add(Skill{Name: "dup", Body: "y"})
	if a.Name != "dup" || b.Name == "dup" || !strings.HasPrefix(b.Name, "dup-") {
		t.Errorf("colisão de nome mal resolvida: %q e %q", a.Name, b.Name)
	}
}

func TestSkillGuidanceEmptyWhenNoneEnabled(t *testing.T) {
	dir := t.TempDir()
	ss, _ := OpenSkills(filepath.Join(dir, "skills.jsonl"))
	ss.Add(Skill{Name: "x", Body: "corpo", Scope: SkillWorker})
	if g := ss.Guidance("worker"); g != "" {
		t.Errorf("sem skills habilitadas, guidance deveria ser vazio, veio %q", g)
	}
}
