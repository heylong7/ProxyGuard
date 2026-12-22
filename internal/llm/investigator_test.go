package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/guard"
	"proxy-guard/internal/store"
)

func TestInvestigatorChatAndResponsesToolCalling(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateUser(&store.User{Name: "alice", UUID: "u-alice", SSKey: "k-alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	tr := core.NewTracker(0)
	hg := guard.NewHostGuard(cfg, st)

	var chatCalls atomic.Int32
	var respCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/chat/completions":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if chatCalls.Add(1) == 1 {
				_, _ = w.Write([]byte(`{
					"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"test-model",
					"choices":[{"index":0,"finish_reason":"tool_calls","message":{
						"role":"assistant","content":"",
						"tool_calls":[{"id":"call_chat_1","type":"function","function":{"name":"get_user_overview","arguments":"{\"user\":\"alice\"}"}}]
					}}]
				}`))
				return
			}
			// Second turn must include tool result containing alice.
			raw, _ := json.Marshal(body["messages"])
			if !strings.Contains(string(raw), "call_chat_1") || !strings.Contains(string(raw), "alice") {
				t.Errorf("chat second turn missing tool output: %s", string(raw))
			}
			_, _ = w.Write([]byte(`{
				"id":"chatcmpl-2","object":"chat.completion","created":2,"model":"test-model",
				"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"chat-ok:alice"}}]
			}`))

		case "/v1/responses":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if respCalls.Add(1) == 1 {
				_, _ = w.Write([]byte(`{
					"id":"resp-1","object":"response","created_at":1,"status":"completed","model":"test-model",
					"output":[{"id":"fc_1","type":"function_call","call_id":"call_resp_1","name":"get_user_overview","arguments":"{\"user\":\"alice\"}"}]
				}`))
				return
			}
			raw, _ := json.Marshal(body["input"])
			if !strings.Contains(string(raw), "call_resp_1") || !strings.Contains(string(raw), "alice") {
				t.Errorf("responses second turn missing function_call_output: %s", string(raw))
			}
			_, _ = w.Write([]byte(`{
				"id":"resp-2","object":"response","created_at":2,"status":"completed","model":"test-model",
				"output":[{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"resp-ok:alice"}]}]
			}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Chat Completions path
	invChat := NewInvestigator(config.LLMConfig{
		BaseURL: srv.URL + "/v1",
		APIKey:  "test-key",
		Model:   "test-model",
		APIType: config.LLMAPIChatCompletions,
	}, st, tr, hg)
	gotChat, err := invChat.Ask(context.Background(), 1, "check alice")
	if err != nil {
		t.Fatalf("chat Ask failed: %v", err)
	}
	if gotChat != "chat-ok:alice" || chatCalls.Load() != 2 {
		t.Fatalf("unexpected chat reply=%q calls=%d", gotChat, chatCalls.Load())
	}

	// 2. Responses API path
	invResp := NewInvestigator(config.LLMConfig{
		BaseURL: srv.URL + "/v1",
		APIKey:  "test-key",
		Model:   "test-model",
		APIType: config.LLMAPIResponses,
	}, st, tr, hg)
	gotResp, err := invResp.Ask(context.Background(), 2, "check alice")
	if err != nil {
		t.Fatalf("responses Ask failed: %v", err)
	}
	if gotResp != "resp-ok:alice" || respCalls.Load() != 2 {
		t.Fatalf("unexpected responses reply=%q calls=%d", gotResp, respCalls.Load())
	}
}
