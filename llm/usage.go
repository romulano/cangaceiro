package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Usage struct {
	Percent float64 `json:"percentual"`
	Window  string  `json:"janela"`
}

func FetchUsage(ctx context.Context, baseURL, token string) (Usage, error) {
	url := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/usage"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Usage{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return Usage{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		msg := strings.TrimSpace(string(body))
		if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
			msg = e.Error.Message
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return Usage{}, fmt.Errorf("%s respondeu HTTP %d: %s", url, resp.StatusCode, msg)
	}
	var raw struct {
		Percent *float64 `json:"percentual"`
		Window  string   `json:"janela"`
	}
	if err := json.Unmarshal(body, &raw); err != nil || raw.Percent == nil {
		return Usage{}, fmt.Errorf("%s: resposta sem o campo percentual", url)
	}
	if *raw.Percent < 0 || *raw.Percent > 100 {
		return Usage{}, fmt.Errorf("%s: percentual fora de 0–100: %v", url, *raw.Percent)
	}
	return Usage{Percent: *raw.Percent, Window: raw.Window}, nil
}
