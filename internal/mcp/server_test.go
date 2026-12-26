package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestServerLifecycleAndTools(t *testing.T) {
	srv := NewServer("wardori", "v0.2.0")
	srv.Register(Tool{
		Name:        "wardori_echo",
		Description: "Echoes the target path.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string"},
			},
		},
	}, func(_ context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if in.Path == "fail" {
			return nil, errors.New("boom")
		}
		return map[string]string{"scanned": in.Path}, nil
	})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wardori_echo","arguments":{"path":"."}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"wardori_echo","arguments":{"path":"fail"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"missing_tool"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"unknown/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	// 1. initialize
	var r1 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatal(err)
	}
	res1 := r1["result"].(map[string]any)
	if res1["protocolVersion"] != "2025-03-26" {
		t.Fatalf("unexpected protocolVersion: %v", res1["protocolVersion"])
	}

	// 4. successful tools/call
	var r4 struct {
		Result callToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &r4); err != nil {
		t.Fatal(err)
	}
	if r4.Result.IsError || len(r4.Result.Content) != 1 || !strings.Contains(r4.Result.Content[0].Text, `"scanned": "."`) {
		t.Fatalf("unexpected tool result: %+v", r4.Result)
	}

	// 5. tool error reported via isError: true
	var r5 struct {
		Result callToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &r5); err != nil {
		t.Fatal(err)
	}
	if !r5.Result.IsError || r5.Result.Content[0].Text != "boom" {
		t.Fatalf("expected isError boom, got: %+v", r5.Result)
	}

	// 6. unknown tool returns JSON-RPC -32602
	var r6 rpcResponse
	if err := json.Unmarshal([]byte(lines[5]), &r6); err != nil {
		t.Fatal(err)
	}
	if r6.Error == nil || r6.Error.Code != -32602 {
		t.Fatalf("expected -32602 for unknown tool, got: %+v", r6.Error)
	}

	// 7. unknown method returns JSON-RPC -32601
	var r7 rpcResponse
	if err := json.Unmarshal([]byte(lines[6]), &r7); err != nil {
		t.Fatal(err)
	}
	if r7.Error == nil || r7.Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got: %+v", r7.Error)
	}
}
