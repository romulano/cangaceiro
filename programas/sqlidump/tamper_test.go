package main

import "testing"

func TestSpace2CommentRespeitaLiterais(t *testing.T) {
	casos := map[string]string{
		"UNION SELECT a,b":             "UNION/**/SELECT/**/a,b",
		"WHERE x = 'John Doe'":         "WHERE/**/x/**/=/**/'John Doe'",
		"a = 'it''s a test' AND b = 1": "a/**/=/**/'it''s a test'/**/AND/**/b/**/=/**/1",
		"no_spaces":                    "no_spaces",
	}
	for in, want := range casos {
		if got := space2comment(in); got != want {
			t.Errorf("space2comment(%q) = %q, queria %q", in, got, want)
		}
	}
}
