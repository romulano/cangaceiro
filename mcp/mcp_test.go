package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeAPI(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tasks", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tasks":[{"id":"t1","status":"done","findings":2}],"current":""}`))
	})
	mux.HandleFunc("/api/mission", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		w.WriteHeader(202)
		w.Write([]byte(`{"status":"aguardando confirmação","task":"t42"}`))
	})
	mux.HandleFunc("/api/tasks/confirm", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"tarefa enfileirada","task":"t42"}`))
	})
	mux.HandleFunc("/api/findings", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"id":1,"title":"FLAG","target":"` + r.URL.Query().Get("task") + `"}]`))
	})
	return httptest.NewServer(mux)
}

func run(t *testing.T, base, input string) string {
	t.Helper()
	var out strings.Builder
	if err := ServeEngagement(context.Background(), base, "", strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeEngagement: %v", err)
	}
	return out.String()
}

func TestInitializeAndToolsList(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	out := run(t, srv.URL, in)
	if !strings.Contains(out, `"serverInfo"`) || !strings.Contains(out, "cangaceiro") {
		t.Errorf("initialize sem serverInfo:\n%s", out)
	}
	for _, tool := range []string{"mission_list", "mission_start", "mission_status", "mission_note", "findings", "mission_report"} {
		if !strings.Contains(out, `"`+tool+`"`) {
			t.Errorf("tools/list sem %q:\n%s", tool, out)
		}
	}
}

func TestToolCallMissionList(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	in := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mission_list","arguments":{}}}` + "\n"
	out := run(t, srv.URL, in)
	if !strings.Contains(out, `t1`) || !strings.Contains(out, `"content"`) {
		t.Errorf("mission_list não devolveu as tarefas:\n%s", out)
	}
}

func TestToolCallMissionStart(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	in := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mission_start","arguments":{"goal":"capturar a flag","scope":["10.0.0.5"]}}}` + "\n"
	out := run(t, srv.URL, in)
	if !strings.Contains(out, "t42") || !strings.Contains(out, "missão iniciada") {
		t.Errorf("mission_start não iniciou/confirmou:\n%s", out)
	}
}

func TestUnknownTool(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	in := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nao_existe","arguments":{}}}` + "\n"
	out := run(t, srv.URL, in)
	if !strings.Contains(out, "desconhecida") {
		t.Errorf("devia erro de ferramenta desconhecida:\n%s", out)
	}
}

func TestMissionStartRequiresGoal(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	in := `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mission_start","arguments":{}}}` + "\n"
	out := run(t, srv.URL, in)
	if !strings.Contains(out, "isError") || !strings.Contains(out, "goal") {
		t.Errorf("mission_start sem goal devia falhar:\n%s", out)
	}
}
