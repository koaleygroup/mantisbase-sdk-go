package mantisbase

import (
	"bytes"
	"context"
	"encoding/base64"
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
	BaseURL     string
	HTTPClient  *http.Client
	mu          sync.RWMutex
	token       string
	refreshPath string
	rt          *realtimeState
	ws          *wsState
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
	if err := c.maybeRefresh(ctx, path); err != nil {
		return err
	}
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
	c.setRefreshPath("/sys/admins/refresh")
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
	c.setRefreshPath("/auth/" + entity + "/refresh")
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
	c.setRefreshPath("/auth/" + entity + "/refresh")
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

func (c *Client) GetSchema(ctx context.Context, nameOrID string) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodGet, "/schemas/"+nameOrID, nil, nil, &rec, false)
	return rec, err
}

func (c *Client) UpdateSchema(ctx context.Context, nameOrID string, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPatch, "/schemas/"+nameOrID, nil, body, &rec, false)
	return rec, err
}

func (c *Client) DeleteSchema(ctx context.Context, nameOrID string) error {
	return c.Send(ctx, http.MethodDelete, "/schemas/"+nameOrID, nil, nil, nil, false)
}

func (c *Client) Metrics(ctx context.Context) (string, error) {
	var out string
	err := c.Send(ctx, http.MethodGet, "/metrics", nil, nil, &out, true)
	return out, err
}

func (c *Client) ListBackups(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/backups", nil, nil, &out, false)
	return out, err
}

func (c *Client) CreateBackup(ctx context.Context, body any) (any, error) {
	if body == nil {
		body = map[string]any{}
	}
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/backups", nil, body, &out, false)
	return out, err
}

func (c *Client) GetBackup(ctx context.Context, id string) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/backups/"+id, nil, nil, &out, false)
	return out, err
}

func (c *Client) Logs(ctx context.Context, query url.Values) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/logs", query, nil, &out, false)
	return out, err
}

func (c *Client) CheckUpdate(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/update", nil, nil, &out, false)
	return out, err
}

func (c *Client) ApplyUpdate(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/update", nil, nil, &out, false)
	return out, err
}

func (c *Client) ListAPIKeys(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/api-keys", nil, nil, &out, false)
	return out, err
}

func (c *Client) CreateAPIKey(ctx context.Context, body any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/api-keys", nil, body, &out, false)
	return out, err
}

func (c *Client) DeleteAPIKey(ctx context.Context, id string) error {
	return c.Send(ctx, http.MethodDelete, "/sys/api-keys/"+id, nil, nil, nil, false)
}

func (c *Client) ListOAuthProviders(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/oauth/providers", nil, nil, &out, false)
	return out, err
}

func (c *Client) CreateOAuthProvider(ctx context.Context, body any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/oauth/providers", nil, body, &out, false)
	return out, err
}

func (c *Client) PatchOAuthProvider(ctx context.Context, id string, body any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPatch, "/sys/oauth/providers/"+id, nil, body, &out, false)
	return out, err
}

func (c *Client) DeleteOAuthProvider(ctx context.Context, id string) error {
	return c.Send(ctx, http.MethodDelete, "/sys/oauth/providers/"+id, nil, nil, nil, false)
}

func (c *Client) EnableEntityOAuth(ctx context.Context, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/oauth/entity-config", nil, body, &out, false)
	return out, err
}

func (c *Client) DisableEntityOAuth(ctx context.Context, body any) error {
	return c.Send(ctx, http.MethodDelete, "/sys/oauth/entity-config", nil, body, nil, false)
}

func (c *Client) GetSettings(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodGet, "/sys/settings/config", nil, nil, &out, false)
	return out, err
}

func (c *Client) UpdateSettings(ctx context.Context, patch any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPatch, "/sys/settings/config", nil, patch, &out, false)
	return out, err
}

func (c *Client) GetSetting(ctx context.Context, key string) (any, error) {
	cfg, err := c.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	return cfg[key], nil
}

func (c *Client) SetSetting(ctx context.Context, key string, value any) (map[string]any, error) {
	return c.UpdateSettings(ctx, map[string]any{key: value})
}

func (c *Client) SmtpTest(ctx context.Context, email string) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/settings/smtp/test", nil, map[string]string{"email": email}, &out, false)
	return out, err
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

func (c *Client) GetFullList(ctx context.Context, entity string, opts ListOptions) ([]map[string]any, error) {
	items := []map[string]any{}
	after := opts.After
	for {
		pageOpts := opts
		pageOpts.After = after
		if pageOpts.Limit == 0 {
			pageOpts.Limit = 100
		}
		page, err := c.List(ctx, entity, pageOpts)
		if err != nil {
			return nil, err
		}
		items = append(items, page.Items...)
		if !page.HasMore || page.Cursor == nil || *page.Cursor == "" {
			break
		}
		after = *page.Cursor
	}
	return items, nil
}

func (c *Client) BatchCreate(ctx context.Context, entity string, records any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/batch/entities/"+entity, nil, records, &out, false)
	return out, err
}

func (c *Client) BatchUpdate(ctx context.Context, entity string, records any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPatch, "/batch/entities/"+entity, nil, records, &out, false)
	return out, err
}

func (c *Client) BatchDelete(ctx context.Context, entity string, ids any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodDelete, "/batch/entities/"+entity, nil, ids, &out, false)
	return out, err
}

func (c *Client) UpdateMultipart(ctx context.Context, entity, id string, fields map[string]string, files map[string][]byte) (map[string]any, error) {
	return c.sendMultipart(ctx, http.MethodPatch, "/entities/"+entity+"/"+id, fields, files)
}

func (c *Client) sendMultipart(ctx context.Context, method, path string, fields map[string]string, files map[string][]byte) (map[string]any, error) {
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
	u := c.apiURL(path)
	req, err := http.NewRequestWithContext(ctx, method, u, &buf)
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

func (c *Client) FileURL(entity, filename string) string {
	return c.apiURL("/files/" + url.PathEscape(entity) + "/" + url.PathEscape(filename))
}

func (c *Client) GetFile(ctx context.Context, entity, filename string) ([]byte, error) {
	return c.getBytes(ctx, "/files/"+entity+"/"+filename)
}

func (c *Client) PatchFileRules(ctx context.Context, entity, filename string, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPatch, "/files/"+entity+"/"+filename, nil, body, &out, false)
	return out, err
}

func (c *Client) ListCustomFiles(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/files", nil, nil, &out, false)
	return out, err
}

func (c *Client) UploadCustomFile(ctx context.Context, filename string, content []byte) (map[string]any, error) {
	return c.sendMultipart(ctx, http.MethodPost, "/files", nil, map[string][]byte{"file": content})
}

func (c *Client) GetCustomFile(ctx context.Context, file string) ([]byte, error) {
	return c.getBytes(ctx, "/files/@scripts/"+file)
}

func (c *Client) PatchCustomFile(ctx context.Context, file string, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPatch, "/files/@scripts/"+file, nil, body, &out, false)
	return out, err
}

func (c *Client) DeleteCustomFile(ctx context.Context, file string) error {
	return c.Send(ctx, http.MethodDelete, "/files/@scripts/"+file, nil, nil, nil, false)
}

func (c *Client) getBytes(ctx context.Context, path string) ([]byte, error) {
	u := c.apiURL(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{URL: u, Status: resp.StatusCode, Response: string(data), Message: fmt.Sprintf("status %d", resp.StatusCode)}
	}
	return data, nil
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
	httpClient := c.HTTPClient
	if httpClient == nil || httpClient.Timeout > 0 {
		httpClient = &http.Client{}
	}
	resp, err := httpClient.Do(req)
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

func (c *Client) setRefreshPath(path string) {
	c.mu.Lock()
	c.refreshPath = path
	c.mu.Unlock()
}

func TokenExpiresSoon(token string, skew time.Duration) bool {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		padded := parts[1] + strings.Repeat("=", (4-len(parts[1])%4)%4)
		payload, err = base64.URLEncoding.DecodeString(padded)
		if err != nil {
			return false
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		return false
	}
	return time.Until(time.Unix(int64(exp), 0)) < skew
}

func (c *Client) maybeRefresh(ctx context.Context, path string) error {
	c.mu.RLock()
	token := c.token
	refreshPath := c.refreshPath
	c.mu.RUnlock()
	if token == "" || refreshPath == "" {
		return nil
	}
	if strings.Contains(path, "/refresh") || strings.Contains(path, "/login") || strings.Contains(path, "/logout") {
		return nil
	}
	if !TokenExpiresSoon(token, 30*time.Second) {
		return nil
	}
	var data map[string]any
	if err := c.Send(ctx, http.MethodPost, refreshPath, nil, nil, &data, false); err != nil {
		return err
	}
	if tok, _ := data["token"].(string); tok != "" {
		c.SetToken(tok)
	}
	return nil
}

func (c *Client) AuthMethods(ctx context.Context, entity string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/methods", nil, nil, &data, false)
	return data, err
}

func (c *Client) RequestOTP(ctx context.Context, entity, email string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/otp/request", nil, map[string]string{"email": email}, &data, false)
	return data, err
}

func (c *Client) LoginOTP(ctx context.Context, entity, email, otp string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/otp/login", nil, map[string]string{"email": email, "otp": otp}, &data, false)
	if err != nil {
		return nil, err
	}
	if tok, _ := data["token"].(string); tok != "" {
		c.SetToken(tok)
	}
	c.setRefreshPath("/auth/" + entity + "/refresh")
	return data, nil
}

func (c *Client) RequestVerification(ctx context.Context, entity, email string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/verify-email/request", nil, map[string]string{"email": email}, &data, false)
	return data, err
}

func (c *Client) ConfirmVerification(ctx context.Context, entity, token string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/verify-email", nil, map[string]string{"token": token}, &data, false)
	return data, err
}

func (c *Client) ConfirmVerificationGET(ctx context.Context, entity, token string) (string, error) {
	q := url.Values{"token": {token}}
	var html string
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/verify-email", q, nil, &html, true)
	return html, err
}

func (c *Client) RequestPasswordReset(ctx context.Context, entity, email string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/password-reset/request", nil, map[string]string{"email": email}, &data, false)
	return data, err
}

func (c *Client) ConfirmPasswordReset(ctx context.Context, entity, token, password string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/password-reset", nil, map[string]string{"token": token, "password": password}, &data, false)
	return data, err
}

func (c *Client) PasswordResetURL(entity, token string) string {
	return c.apiURL("/auth/"+entity+"/password-reset") + "?token=" + url.QueryEscape(token)
}

func (c *Client) OAuthAuthorizeURL(entity, provider, redirectURI string) string {
	u := c.apiURL("/auth/" + entity + "/oauth/authorize/" + provider)
	if redirectURI != "" {
		u += "?redirect_uri=" + url.QueryEscape(redirectURI)
	}
	return u
}

func (c *Client) OAuthProviders(ctx context.Context, entity string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/oauth/providers", nil, nil, &data, false)
	return data, err
}

func (c *Client) OAuthAccounts(ctx context.Context, entity string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/oauth/accounts", nil, nil, &data, false)
	return data, err
}

func (c *Client) OAuthLink(ctx context.Context, entity, provider string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/oauth/link/"+provider, nil, nil, &data, false)
	return data, err
}

func (c *Client) OAuthUnlink(ctx context.Context, entity, provider string) error {
	return c.Send(ctx, http.MethodDelete, "/auth/"+entity+"/oauth/link/"+provider, nil, nil, nil, false)
}

func (c *Client) ListEntityAPIKeys(ctx context.Context, entity string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/api-keys", nil, nil, &data, false)
	return data, err
}

func (c *Client) CreateEntityAPIKey(ctx context.Context, entity string, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/api-keys", nil, body, &data, false)
	return data, err
}

func (c *Client) DeleteEntityAPIKey(ctx context.Context, entity, id string) error {
	return c.Send(ctx, http.MethodDelete, "/auth/"+entity+"/api-keys/"+id, nil, nil, nil, false)
}

func (c *Client) RefreshAdmin(ctx context.Context) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/admins/refresh", nil, nil, &data, false)
	if err != nil {
		return nil, err
	}
	if tok, _ := data["token"].(string); tok != "" {
		c.SetToken(tok)
	}
	c.setRefreshPath("/sys/admins/refresh")
	return data, nil
}

func (c *Client) LogoutAdmin(ctx context.Context) error {
	err := c.Send(ctx, http.MethodPost, "/sys/admins/logout", nil, nil, nil, false)
	c.SetToken("")
	return err
}

func (c *Client) SetupAdmin(ctx context.Context, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/admins/setup", nil, body, &data, false)
	return data, err
}

func (c *Client) ListAdmins(ctx context.Context) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/sys/admins", nil, nil, &data, false)
	return data, err
}

func (c *Client) GetAdmin(ctx context.Context, id string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodGet, "/sys/admins/"+id, nil, nil, &data, false)
	return data, err
}

func (c *Client) CreateAdmin(ctx context.Context, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/admins", nil, body, &data, false)
	return data, err
}

func (c *Client) UpdateAdmin(ctx context.Context, id string, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPatch, "/sys/admins/"+id, nil, body, &data, false)
	return data, err
}

func (c *Client) DeleteAdmin(ctx context.Context, id string) error {
	return c.Send(ctx, http.MethodDelete, "/sys/admins/"+id, nil, nil, nil, false)
}
