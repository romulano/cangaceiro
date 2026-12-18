package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type Bucket struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Public   bool   `json:"public"`
	Owner    string `json:"owner"`
	Created  string `json:"created_at"`
	MimeTipo any    `json:"allowed_mime_types"`
}

func (c *cliente) listarBuckets(ctx context.Context) ([]Bucket, int, error) {
	r, err := c.get(ctx, "/storage/v1/bucket", nil)
	if err != nil {
		return nil, 0, err
	}
	if r.Status != 200 {
		return nil, r.Status, nil
	}
	var bs []Bucket
	if err := json.Unmarshal([]byte(r.Corpo), &bs); err != nil {
		return nil, r.Status, err
	}
	return bs, r.Status, nil
}

type Objeto struct {
	Name     string         `json:"name"`
	ID       string         `json:"id"`
	Metadata map[string]any `json:"metadata"`
}

func (c *cliente) listarObjetos(ctx context.Context, bucket string, limite int) ([]Objeto, int, error) {
	corpo, _ := json.Marshal(map[string]any{
		"prefix": "", "limit": limite, "offset": 0,
		"sortBy": map[string]string{"column": "name", "order": "asc"},
	})
	r, err := c.req(ctx, "POST", "/storage/v1/object/list/"+bucket, corpo, nil)
	if err != nil {
		return nil, 0, err
	}
	if r.Status != 200 {
		return nil, r.Status, nil
	}
	var os []Objeto
	if err := json.Unmarshal([]byte(r.Corpo), &os); err != nil {
		return nil, r.Status, err
	}
	return os, r.Status, nil
}

func (c *cliente) urlPublica(bucket, objeto string) string {
	return c.base + "/storage/v1/object/public/" + bucket + "/" + objeto
}

var bucketsComuns = []string{
	"public", "avatars", "avatar", "uploads", "upload", "files", "documents",
	"docs", "images", "img", "photos", "media", "assets", "static", "attachments",
	"profile-pictures", "profile_pictures", "user-uploads", "user_uploads",
	"private", "backups", "backup", "exports", "reports", "invoices", "receipts",
	"videos", "audio", "temp", "tmp", "cdn", "storage", "data", "logs",
}

func (c *cliente) sondarBucket(ctx context.Context, nome string) (existe bool, listavel bool, n int) {
	objs, status, err := c.listarObjetos(ctx, nome, 100)
	if err != nil {
		return false, false, 0
	}
	switch {
	case status == 200:
		return true, true, len(objs)
	case status == 404:
		return false, false, 0
	default:
		return true, false, 0
	}
}

var funcoesComuns = []string{
	"hello-world", "hello", "webhook", "webhooks", "stripe-webhook", "payment",
	"checkout", "create-checkout-session", "send-email", "email", "notify",
	"notification", "upload", "process", "generate", "chat", "ai", "openai",
	"admin", "cron", "sync", "import", "export", "report", "auth", "login",
	"register", "reset-password", "verify", "callback", "api", "proxy",
}

func (c *cliente) sondarFuncao(ctx context.Context, nome string) (existe bool, exigeJWT bool, status int) {
	semChave := *c
	semChave.key, semChave.bearer = "", ""
	r, err := semChave.req(ctx, "POST", "/functions/v1/"+nome, []byte("{}"), nil)
	if err != nil {
		return false, false, 0
	}
	switch r.Status {
	case 404:
		return false, false, r.Status
	case 401, 403:
		return true, true, r.Status
	default:
		return true, false, r.Status
	}
}

type Sessao struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	User        struct {
		ID           string `json:"id"`
		Email        string `json:"email"`
		Role         string `json:"role"`
		ConfirmedAt  string `json:"confirmed_at"`
		EmailConfirm string `json:"email_confirmed_at"`
	} `json:"user"`
	ErrorCode string `json:"error_code"`
	Msg       string `json:"msg"`
}

func (c *cliente) cadastrar(ctx context.Context, email, senha string) (*Sessao, int, error) {
	corpo, _ := json.Marshal(map[string]string{"email": email, "password": senha})
	r, err := c.req(ctx, "POST", "/auth/v1/signup", corpo, nil)
	if err != nil {
		return nil, 0, err
	}
	var s Sessao
	if err := json.Unmarshal([]byte(r.Corpo), &s); err != nil {
		return nil, r.Status, fmt.Errorf("resposta não-JSON de /auth/v1/signup: %s", clip(r.Corpo, 200))
	}
	return &s, r.Status, nil
}

func (c *cliente) entrar(ctx context.Context, email, senha string) (*Sessao, int, error) {
	corpo, _ := json.Marshal(map[string]string{"email": email, "password": senha})
	r, err := c.req(ctx, "POST", "/auth/v1/token?grant_type=password", corpo, nil)
	if err != nil {
		return nil, 0, err
	}
	var s Sessao
	if err := json.Unmarshal([]byte(r.Corpo), &s); err != nil {
		return nil, r.Status, fmt.Errorf("resposta não-JSON de /auth/v1/token: %s", clip(r.Corpo, 200))
	}
	return &s, r.Status, nil
}

func (c *cliente) inserir(ctx context.Context, tabela string, linha map[string]any) (int, string, error) {
	corpo, _ := json.Marshal(linha)
	r, err := c.req(ctx, "POST", "/rest/v1/"+tabela, corpo, map[string]string{
		"Prefer": "return=representation",
	})
	if err != nil {
		return 0, "", err
	}
	return r.Status, r.Corpo, nil
}

func marcaDeTeste(id string) string {
	return "supaprobe-teste-" + id + " (registro de auditoria; pode apagar)"
}

func colunaTextoLivre(cols []string) string {
	ruins := map[string]bool{
		"id": true, "uuid": true, "created_at": true, "updated_at": true,
		"inserted_at": true, "deleted_at": true, "user_id": true, "owner": true,
	}
	for _, prefer := range []string{"name", "title", "message", "content", "body", "text", "description", "comment", "nome", "mensagem"} {
		for _, c := range cols {
			if strings.EqualFold(c, prefer) {
				return c
			}
		}
	}
	for _, c := range cols {
		if !ruins[strings.ToLower(c)] {
			return c
		}
	}
	return ""
}
