package main

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

var tabelasComuns = []string{
	"users", "user", "profiles", "profile", "accounts", "account", "members",
	"customers", "clients", "employees", "admins", "administrators", "staff",
	"user_profiles", "user_roles", "roles", "permissions", "user_settings",
	"auth_users", "app_users", "people", "contacts", "leads", "subscribers",
	"credentials", "api_keys", "apikeys", "tokens", "sessions", "secrets",
	"invites", "invitations", "password_resets", "otps", "two_factor",
	"orders", "order_items", "products", "items", "inventory", "stock",
	"payments", "transactions", "invoices", "subscriptions", "plans", "prices",
	"carts", "cart_items", "coupons", "discounts", "refunds", "wallets",
	"bookings", "reservations", "appointments", "tickets", "shipments",
	"addresses", "companies", "organizations", "orgs", "teams", "workspaces",
	"projects", "tasks", "todos", "issues", "boards", "sprints",
	"posts", "articles", "blogs", "pages", "comments", "messages", "chats",
	"conversations", "threads", "notifications", "reviews", "ratings", "likes",
	"follows", "friends", "groups", "categories", "tags", "media", "images",
	"videos", "files", "documents", "uploads", "attachments", "notes",
	"logs", "audit_log", "audit_logs", "events", "analytics", "metrics",
	"activity", "activities", "errors", "jobs", "queue", "webhooks",
	"settings", "config", "configurations", "feature_flags", "migrations",
	"contact_messages", "contacts_form", "form_submissions", "submissions",
	"feedback", "waitlist", "newsletter", "emails", "signups", "applications",
	"candidates", "responses", "surveys", "votes", "polls", "registrations",
	"patients", "doctors", "prescriptions", "medications", "students",
	"courses", "lessons", "enrollments", "grades", "flags", "secrets_store",
}

func tabelasDaSpec(corpo string) []string {
	var spec struct {
		Definitions map[string]any `json:"definitions"`
		Paths       map[string]any `json:"paths"`
		Components  struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if json.Unmarshal([]byte(corpo), &spec) != nil {
		return nil
	}
	visto := map[string]bool{}
	junta := func(n string) {
		n = strings.TrimPrefix(strings.Trim(n, "/"), "rest/v1/")
		if n == "" || strings.HasPrefix(n, "rpc/") || strings.Contains(n, "{") || visto[n] {
			return
		}
		visto[n] = true
	}
	for n := range spec.Definitions {
		junta(n)
	}
	for n := range spec.Components.Schemas {
		junta(n)
	}
	for p := range spec.Paths {
		junta(p)
	}
	out := make([]string, 0, len(visto))
	for n := range visto {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func funcoesDaSpec(corpo string) []string {
	var spec struct {
		Paths map[string]any `json:"paths"`
	}
	if json.Unmarshal([]byte(corpo), &spec) != nil {
		return nil
	}
	var out []string
	for p := range spec.Paths {
		limpo := strings.Trim(p, "/")
		if n := strings.TrimPrefix(limpo, "rpc/"); n != limpo && n != "" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func enumerar(ctx context.Context, c *cliente, nomes []string, conc int) []Acesso {
	if conc < 1 {
		conc = 1
	}
	out := make([]Acesso, len(nomes))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, n := range nomes {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = c.testarTabela(ctx, n)
		}(i, n)
	}
	wg.Wait()
	return out
}

func (c *cliente) dump(ctx context.Context, tabela string, limite int) (string, error) {
	r, err := c.get(ctx, "/rest/v1/"+tabela+"?select=*&limit="+itoa(limite), nil)
	if err != nil {
		return "", err
	}
	return r.Corpo, nil
}

func (c *cliente) dumpUUID(ctx context.Context, tabela, coluna string, limite int) (string, error) {
	q := "/rest/v1/" + tabela + "?select=*&" + coluna +
		"=gt.00000000-0000-0000-0000-000000000000&limit=" + itoa(limite)
	r, err := c.get(ctx, q, nil)
	if err != nil {
		return "", err
	}
	return r.Corpo, nil
}

func emailsDe(corpo string) []string {
	var linhas []map[string]any
	if json.Unmarshal([]byte(corpo), &linhas) != nil {
		return nil
	}
	visto := map[string]bool{}
	var out []string
	for _, l := range linhas {
		for k, v := range l {
			low := strings.ToLower(k)
			if low != "email" && low != "e_mail" && low != "mail" && low != "username" && low != "user_name" {
				continue
			}
			s, ok := v.(string)
			if !ok || s == "" || visto[s] {
				continue
			}
			visto[s], out = true, append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func sortStrings(s []string) { sort.Strings(s) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
