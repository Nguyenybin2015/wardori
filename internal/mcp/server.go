// Package mcp implements a minimal, dependency-free Model Context Protocol
// (MCP) server over newline-delimited JSON-RPC 2.0 stdio.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

const (
	defaultProtocolVersion = "2024-11-05"
	maxMessageBytes        = 16 << 20 // 16 MiB safety cap per JSON-RPC frame
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// Tool describes an MCP tool exposed by the server.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ToolHandler executes a tool call and returns a structured result (marshaled
// to JSON text for the MCP client) or an error.
type ToolHandler func(ctx context.Context, args json.RawMessage) (any, error)

// Server serves registered MCP tools over stdio JSON-RPC 2.0.
type Server struct {
	name     string
	version  string
	tools    map[string]Tool
	handlers map[string]ToolHandler
}

// NewServer constructs an MCP server with the given server name and version.
func NewServer(name, version string) *Server {
	if name == "" {
		name = "wardori"
	}
	if version == "" {
		version = "dev"
	}
	return &Server{
		name:     name,
		version:  version,
		tools:    make(map[string]Tool),
		handlers: make(map[string]ToolHandler),
	}
}

// Register adds a tool and its handler to the server.
func (s *Server) Register(t Tool, h ToolHandler) {
	s.tools[t.Name] = t
	s.handlers[t.Name] = h
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Serve reads JSON-RPC 2.0 requests line-by-line from r and writes responses
// to w until EOF or ctx cancellation. Output frames are strictly terminated with
// a single raw '\n' (LF) byte without CRLF corruption.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	first := true

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := readLineLimited(br, maxMessageBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(bytes.TrimSpace(line)) == 0 {
					return nil
				}
			} else {
				return err
			}
		}
		if first {
			first = false
			line = bytes.TrimPrefix(line, utf8BOM)
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		resp := s.handleFrame(ctx, trimmed)
		if resp != nil {
			if encErr := writeFrame(w, resp); encErr != nil {
				return encErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func writeFrame(w io.Writer, resp *rpcResponse) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		return err
	}
	frame := bytes.TrimRight(buf.Bytes(), "\r\n")
	if bytes.ContainsAny(frame, "\r\n") {
		return errors.New("json-rpc response frame contains raw newline")
	}
	frame = append(frame, '\n')
	_, err := w.Write(frame)
	return err
}

func readLineLimited(br *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return nil, fmt.Errorf("json-rpc message exceeds %d bytes", limit)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
	}
}

func (s *Server) handleFrame(ctx context.Context, raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}
	}

	// Notifications have no id and must not receive a response.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	if req.Method == "" {
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid request: missing method"},
		}
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		pv := defaultProtocolVersion
		if params.ProtocolVersion == "2024-11-05" || params.ProtocolVersion == "2025-03-26" {
			pv = params.ProtocolVersion
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]string{
					"name":    s.name,
					"version": s.version,
				},
			},
		}

	case "notifications/initialized", "notifications/cancelled":
		return nil

	case "ping":
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		names := make([]string, 0, len(s.tools))
		for name := range s.tools {
			names = append(names, name)
		}
		sort.Strings(names)
		list := make([]Tool, 0, len(names))
		for _, name := range names {
			list = append(list, s.tools[name])
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": list},
		}

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: tool name required"},
			}
		}
		handler, ok := s.handlers[params.Name]
		if !ok {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", params.Name)},
			}
		}
		args := params.Arguments
		if len(bytes.TrimSpace(args)) == 0 {
			args = json.RawMessage("{}")
		}
		res, err := handler(ctx, args)
		if err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: callToolResult{
					Content: []textContent{{Type: "text", Text: err.Error()}},
					IsError: true,
				},
			}
		}
		var text string
		switch v := res.(type) {
		case string:
			text = v
		default:
			b, mErr := json.MarshalIndent(v, "", "  ")
			if mErr != nil {
				return &rpcResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result: callToolResult{
						Content: []textContent{{Type: "text", Text: "marshal result: " + mErr.Error()}},
						IsError: true,
					},
				}
			}
			text = string(b)
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: callToolResult{
				Content: []textContent{{Type: "text", Text: text}},
			},
		}

	default:
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}
