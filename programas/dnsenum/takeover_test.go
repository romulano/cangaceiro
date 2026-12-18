package main

import "testing"

func TestTakeoverSuspeito(t *testing.T) {
	casos := map[string]string{
		"foo.s3.amazonaws.com.": "AWS S3",
		"bar.github.io":         "GitHub Pages",
		"app.herokuapp.com":     "Heroku",
		"x.azurewebsites.net":   "Azure App Service",
		"legit.exemplo.com":     "",
		"cdn.cloudflare.net":    "",
	}
	for in, want := range casos {
		if got := takeoverSuspeito(in); got != want {
			t.Errorf("takeoverSuspeito(%q) = %q, queria %q", in, got, want)
		}
	}
}
