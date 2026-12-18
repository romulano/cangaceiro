package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/store"
)

type AddAsset struct{ Store *store.Store }

func (t *AddAsset) Name() string { return "add_asset" }
func (t *AddAsset) Description() string {
	return "Registra um ativo descoberto no grafo do alvo. type: host|service|endpoint|tech|cred. " +
		"value: identidade (ex.: 10.0.0.5 · 10.0.0.5:443/tcp · https://site/login · nginx/1.18). " +
		"parent (opcional): o value do ativo pai (serviço→host, endpoint→serviço/host). Dedup automático."
}
func (t *AddAsset) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"type":{"type":"string","description":"host | service | endpoint | tech | cred"},
"value":{"type":"string","description":"Identidade do ativo."},
"parent":{"type":"string","description":"value do ativo pai (opcional)."},
"meta":{"type":"object","description":"Pares extras (versão, título, etc.).","additionalProperties":{"type":"string"}}
},"required":["type","value"]}`)
}
func (t *AddAsset) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Type   string            `json:"type"`
		Value  string            `json:"value"`
		Parent string            `json:"parent"`
		Meta   map[string]string `json:"meta"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if a.Type == "" || a.Value == "" {
		return "", fmt.Errorf("type e value são obrigatórios")
	}
	id, created := t.Store.AddAsset(store.Asset{Type: a.Type, Value: a.Value, Parent: a.Parent, Meta: a.Meta})
	if created {
		return fmt.Sprintf("ativo #%d criado: %s %s", id, a.Type, a.Value), nil
	}
	return fmt.Sprintf("ativo #%d atualizado: %s %s", id, a.Type, a.Value), nil
}

type ListAssets struct{ Store *store.Store }

func (t *ListAssets) Name() string { return "list_assets" }
func (t *ListAssets) Description() string {
	return "Lista os ativos já descobertos no alvo (host/serviço/endpoint/etc.)."
}
func (t *ListAssets) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}
func (t *ListAssets) Run(_ context.Context, _ json.RawMessage) (string, error) {
	assets := t.Store.AssetsFor(t.Store.CurrentTask())
	if len(assets) == 0 {
		return "(nenhum ativo registrado ainda)", nil
	}
	var b strings.Builder
	for _, a := range assets {
		fmt.Fprintf(&b, "#%d [%s] %s", a.ID, a.Type, a.Value)
		if a.Parent != "" {
			fmt.Fprintf(&b, " ← %s", a.Parent)
		}
		if len(a.Meta) > 0 {
			bs, _ := json.Marshal(a.Meta)
			fmt.Fprintf(&b, " %s", string(bs))
		}
		b.WriteString("\n")
	}
	return b.String(), nil
}
