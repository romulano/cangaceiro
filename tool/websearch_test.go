package tool

import "testing"

func TestParseDDG(t *testing.T) {
	body := `
<div class="result">
  <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fnvd.nist.gov%2Fvuln%2Fdetail%2FCVE-2021-1234&amp;rut=abc">CVE-2021-1234 &amp; detalhe</a>
  <a class="result__snippet" href="x">Um <b>path traversal</b> no servidor.</a>
</div>
<div class="result">
  <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexploit-db.com%2Fexploits%2F42">Exploit DB 42</a>
  <a class="result__snippet" href="x">PoC publicado.</a>
</div>`
	res := parseDDG(body)
	if len(res) != 2 {
		t.Fatalf("esperava 2 resultados, veio %d", len(res))
	}
	if res[0].URL != "https://nvd.nist.gov/vuln/detail/CVE-2021-1234" {
		t.Errorf("url[0] = %q", res[0].URL)
	}
	if res[0].Title != "CVE-2021-1234 & detalhe" {
		t.Errorf("title[0] = %q", res[0].Title)
	}
	if res[0].Snippet != "Um path traversal no servidor." {
		t.Errorf("snippet[0] = %q", res[0].Snippet)
	}
	if res[1].URL != "https://exploit-db.com/exploits/42" {
		t.Errorf("url[1] = %q", res[1].URL)
	}
}
