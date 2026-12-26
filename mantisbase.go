package mantisbase

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// APIError is returned for non-2xx HTTP responses.
type APIError struct {
	URL      string
	Status   int
	Response any
	Message  string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("mantisbase: status %d", e.Status)
}

// Client talks to a running MantisBase server over HTTP.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	mu         sync.RWMutex
	token      string
}

// New returns a client. Empty baseURL defaults to http://localhost:7070.
func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = "http://localhost:7070"
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) Token() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

func (c *Client) SetToken(token string) {
	c.mu.Lock()
	c.token = token
	c.mu.Unlock()
}

func (c *Client) apiURL(path string) string {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if strings.HasPrefix(path, "/api/v1") {
		return c.BaseURL + path
	}
	return c.BaseURL + "/api/v1" + path
}

// Health calls GET /health (no envelope).
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodGet, "/health", nil, nil, &out, true)
	return out, err
}

// Send performs an HTTP request. When raw is false, a {status,data,error} envelope is unwrapped.
func (c *Client) Send(ctx context.Context, method, path string, query url.Values, body any, out any, raw bool) error {
	u := c.apiURL(path)
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var parsed any
	if len(data) > 0 {
		if json.Valid(data) {
			_ = json.Unmarshal(data, &parsed)
		} else {
			parsed = string(data)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := fmt.Sprintf("status %d", resp.StatusCode)
		if m, ok := parsed.(map[string]any); ok {
			if e, ok := m["error"].(string); ok && e != "" {
				msg = e
			}
		}
		return &APIError{URL: u, Status: resp.StatusCode, Response: parsed, Message: msg}
	}
	if out == nil {
		return nil
	}
	if raw {
		return decodeInto(data, out)
	}
	var env struct {
		Status int             `json:"status"`
		Data   json.RawMessage `json:"data"`
		Error  any             `json:"error"`
	}
	if err := json.Unmarshal(data, &env); err == nil && env.Data != nil {
		return decodeInto(env.Data, out)
	}
	return decodeInto(data, out)
}

func decodeInto(data []byte, out any) error {
	if out == nil {
		return nil
	}
	if s, ok := out.(*string); ok {
		*s = string(data)
		return nil
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (c *Client) LoginAdmin(ctx context.Context, identity, password string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/admins/login", nil, map[string]string{"identity": identity, "password": password}, &data, false)
	if err != nil {
		return nil, err
	}
	if tok, _ := data["token"].(string); tok != "" {
		c.SetToken(tok)
	}
	return data, nil
}

func (c *Client) Login(ctx context.Context, entity, identity, password string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/login", nil, map[string]string{"identity": identity, "password": password}, &data, false)
	if err != nil {
		return nil, err
	}
	if tok, _ := data["token"].(string); tok != "" {
		c.SetToken(tok)
	}
	return data, nil
}

func (c *Client) Refresh(ctx context.Context, entity string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/refresh", nil, nil, &data, false)
	if err != nil {
		return nil, err
	}
	if tok, _ := data["token"].(string); tok != "" {
		c.SetToken(tok)
	}
	return data, nil
}

func (c *Client) Logout(ctx context.Context, entity string) error {
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/logout", nil, nil, nil, false)
	c.SetToken("")
	return err
}

func (c *Client) Verify(ctx context.Context) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodGet, "/auth/verify", nil, nil, &data, false)
	return data, err
}

type ListOptions struct {
	Limit  int
	After  string
	Filter any
	Sort   string
	Fields string
	Expand string
}

type ListPage struct {
	ItemsCount int              `json:"items_count"`
	Limit      int              `json:"limit"`
	HasMore    bool             `json:"has_more"`
	Cursor     *string          `json:"cursor"`
	Items      []map[string]any `json:"items"`
}

func (c *Client) List(ctx context.Context, entity string, opts ListOptions) (*ListPage, error) {
	q := url.Values{}
	if opts.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", opts.Limit))
	}
	if opts.After != "" {
		q.Set("after", opts.After)
	}
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	if opts.Fields != "" {
		q.Set("fields", opts.Fields)
	}
	if opts.Expand != "" {
		q.Set("expand", opts.Expand)
	}
	if opts.Filter != nil {
		switch f := opts.Filter.(type) {
		case string:
			q.Set("filter", f)
		default:
			b, err := json.Marshal(f)
			if err != nil {
				return nil, err
			}
			q.Set("filter", string(b))
		}
	}
	var page ListPage
	err := c.Send(ctx, http.MethodGet, "/entities/"+entity, q, nil, &page, false)
	return &page, err
}

func (c *Client) Get(ctx context.Context, entity, id string) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodGet, "/entities/"+entity+"/"+id, nil, nil, &rec, false)
	return rec, err
}

func (c *Client) Create(ctx context.Context, entity string, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPost, "/entities/"+entity, nil, body, &rec, false)
	return rec, err
}

func (c *Client) Update(ctx context.Context, entity, id string, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPatch, "/entities/"+entity+"/"+id, nil, body, &rec, false)
	return rec, err
}

func (c *Client) Delete(ctx context.Context, entity, id string) error {
	return c.Send(ctx, http.MethodDelete, "/entities/"+entity+"/"+id, nil, nil, nil, false)
}

func (c *Client) CreateSchema(ctx context.Context, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPost, "/schemas", nil, body, &rec, false)
	return rec, err
}

func (c *Client) ListSchemas(ctx context.Context) (any, error) {
	var rec any
	err := c.Send(ctx, http.MethodGet, "/schemas", nil, nil, &rec, false)
	return rec, err
}

func (c *Client) CreateMultipart(ctx context.Context, entity string, fields map[string]string, files map[string][]byte) (map[string]any, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = w.WriteField(k, v)
	}
	for name, content := range files {
		fw, err := w.CreateFormFile(name, name)
		if err != nil {
			return nil, err
		}
		if _, err := fw.Write(content); err != nil {
			return nil, err
		}
	}
	_ = w.Close()
	u := c.apiURL("/entities/" + entity)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, &APIError{URL: u, Status: resp.StatusCode, Response: string(data)}
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return env.Data, nil
}

func (c *Client) BatchCreate(ctx context.Context, entity string, records any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/batch/entities/"+entity, nil, records, &out, false)
	return out, err
}

func (c *Client) SubscribeSSE(ctx context.Context, topics string, onEvent func(event string, data []byte)) error {
	u := c.apiURL("/realtime")
	if topics != "" {
		u += "?topics=" + url.QueryEscape(topics)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	event := "message"
	for {
		n, err := resp.Body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := strings.TrimRight(string(buf[:i]), "\r")
				buf = buf[i+1:]
				if strings.HasPrefix(line, "event:") {
					event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
				} else if strings.HasPrefix(line, "data:") {
					onEvent(event, []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))))
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
