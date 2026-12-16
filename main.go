package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var Version = "1.1.0"

const RepoName = "TarsWazuh"

type Client struct {
	Endpoint string
	APIKey   string
	Username string
	Password string
	Client   *http.Client

	mu    sync.Mutex
	token string
}

func NewClient(endpoint, apiKey string) *Client {
	if endpoint == "" {
		endpoint = "http://127.0.0.1:55000"
	}
	return &Client{
		Endpoint: strings.TrimRight(endpoint, "/"),
		APIKey:   apiKey,
		Client:   &http.Client{Timeout: 30 * time.Second},
	}
}

func loadConfig() map[string]string {
	return map[string]string{
		"endpoint": os.Getenv("TARS_MCP_ENDPOINT"),
		"api_key":  os.Getenv("TARS_MCP_API_KEY"),
		"username": os.Getenv("TARS_WAZUH_USER"),
		"password": os.Getenv("TARS_WAZUH_PASS"),
	}
}

func (c *Client) authToken(ctx context.Context) (string, error) {
	if c.Username == "" || c.Password == "" {
		return c.APIKey, nil
	}
	c.mu.Lock()
	if c.token != "" {
		t := c.token
		c.mu.Unlock()
		return t, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+"/security/user/authenticate", nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.Username, c.Password)
	resp, err := c.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("Wazuh 认证失败 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Data.Token == "" {
		return "", fmt.Errorf("Wazuh 认证响应缺少 token")
	}
	c.mu.Lock()
	c.token = out.Data.Token
	c.mu.Unlock()
	return c.token, nil
}

func (c *Client) req(ctx context.Context, method, path string, body interface{}) (map[string]interface{}, error) {
	var bodyR io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyR = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, bodyR)
	if err != nil {
		return nil, err
	}
	if token, err := c.authToken(ctx); err == nil && token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, fmt.Errorf("Wazuh HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var result map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&result); err != nil {
		return map[string]interface{}{"raw": "non-JSON response"}, nil
	}
	return result, nil
}

func toolDefinitions() []map[string]interface{} {
	return []map[string]interface{}{
		{
			"name":        "wazuh_agents",
			"description": "List Wazuh agents, optionally filtered by status (active/disconnected/never_connected/pending).",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"status": map[string]interface{}{"type": "string", "description": "Agent status filter"},
					"limit":  map[string]interface{}{"type": "integer", "description": "Maximum agents to return (1-500, default 100)"},
				},
				"required": []interface{}{},
			},
		},
		{
			"name":        "wazuh_alerts",
			"description": "Query recent Wazuh security alerts.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"limit": map[string]interface{}{"type": "integer", "description": "Maximum alerts to return (1-500, default 20)"},
				},
				"required": []interface{}{},
			},
		},
	}
}

func callTool(ctx context.Context, client *Client, name string, args map[string]interface{}) (interface{}, error) {
	switch name {
	case "wazuh_agents":
		status, _ := args["status"].(string)
		q := url.Values{}
		if status != "" {
			q.Set("status", status)
		}
		limit := intArg(args, "limit", 100, 1, 500)
		q.Set("limit", strconv.Itoa(limit))
		return client.req(ctx, http.MethodGet, "/agents?"+q.Encode(), nil)
	case "wazuh_alerts":
		limit := intArg(args, "limit", 20, 1, 500)
		q := url.Values{}
		q.Set("limit", strconv.Itoa(limit))
		return client.req(ctx, http.MethodGet, "/alerts?"+q.Encode(), nil)
	default:
		return nil, fmt.Errorf("不认识工具：%s", name)
	}
}

func intArg(args map[string]interface{}, key string, def, min, max int) int {
	var n int
	switch v := args[key].(type) {
	case float64:
		n = int(v)
	case int:
		n = v
	case string:
		n, _ = strconv.Atoi(v)
	}
	if n < min || n > max {
		return def
	}
	return n
}

func main() {
	version := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *version {
		fmt.Printf("%s v%s\n", RepoName, Version)
		return
	}
	cfg := loadConfig()
	client := NewClient(cfg["endpoint"], cfg["api_key"])
	client.Username = cfg["username"]
	client.Password = cfg["password"]
	log.Printf("[%s] starting v%s endpoint=%s", RepoName, Version, client.Endpoint)
	mode := os.Getenv("TARS_MCP_MODE")
	if mode == "" {
		mode = "stdio"
	}
	if mode == "stdio" {
		runStdioServer(client)
		return
	}
	srv := &http.Server{Addr: ":8080", ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { withClient(client, healthHandler)(w, r) })
	http.HandleFunc("/tools", func(w http.ResponseWriter, r *http.Request) { withClient(client, toolsHandler)(w, r) })
	http.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) { withClient(client, invokeHandler)(w, r) })
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Printf("[%s] shutting down", RepoName)
		_ = srv.Close()
	}()
	log.Printf("[%s] HTTP listening on %s", RepoName, srv.Addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

func withClient(client *Client, fn func(http.ResponseWriter, *http.Request, *Client)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		fn(w, r, client)
	}
}

func healthHandler(w http.ResponseWriter, r *http.Request, client *Client) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	up := map[string]interface{}{"healthy": false}
	if _, err := client.req(ctx, http.MethodGet, "/health", nil); err == nil {
		up["healthy"] = true
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "ok", "version": Version, "name": RepoName, "upstream": up,
		"time": time.Now().UTC().Format(time.RFC3339),
	})
}

func toolsHandler(w http.ResponseWriter, r *http.Request, client *Client) {
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"tools": toolDefinitions()})
}

func invokeHandler(w http.ResponseWriter, r *http.Request, client *Client) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": "只接受 POST 请求"})
		return
	}
	var req struct {
		Tool   string                 `json:"tool"`
		Params map[string]interface{} `json:"params"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": fmt.Sprintf("解析失败：%v", err)})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	result, err := callTool(ctx, client, req.Tool, req.Params)
	if err != nil {
		status := http.StatusBadGateway
		if strings.HasPrefix(err.Error(), "不认识工具") {
			status = http.StatusBadRequest
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": result})
}

func runStdioServer(client *Client) {
	log.Printf("[%s] stdio mode", RepoName)
	dec := json.NewDecoder(bufio.NewReaderSize(os.Stdin, 1<<20))
	enc := json.NewEncoder(os.Stdout)
	for {
		var msg map[string]interface{}
		if err := dec.Decode(&msg); err != nil {
			return
		}
		id, hasID := msg["id"]
		method, _ := msg["method"].(string)
		if !hasID && (method == "notifications/initialized" || strings.HasPrefix(method, "notifications/")) {
			continue
		}
		var resp map[string]interface{}
		switch method {
		case "initialize":
			resp = map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo":      map[string]interface{}{"name": RepoName, "version": Version},
			}
		case "ping":
			resp = map[string]interface{}{}
		case "tools/list":
			resp = map[string]interface{}{"tools": toolDefinitions()}
		case "tools/call":
			params, _ := msg["params"].(map[string]interface{})
			toolName, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]interface{})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			result, err := callTool(ctx, client, toolName, args)
			cancel()
			payload := map[string]interface{}{"content": []map[string]string{{"type": "text", "text": ""}}, "isError": false}
			if err != nil {
				payload["isError"] = true
				payload["content"] = []map[string]string{{"type": "text", "text": err.Error()}}
			} else {
				data, _ := json.Marshal(result)
				payload["content"] = []map[string]string{{"type": "text", "text": string(data)}}
			}
			resp = payload
		default:
			_ = enc.Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "error": map[string]interface{}{"code": -32601, "message": "Method not found"}})
			continue
		}
		_ = enc.Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": resp})
	}
}
