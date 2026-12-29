// Package mantisbase is the official Go HTTP SDK for MantisBase.
//
// Typed methods unwrap the {status,data,error} envelope. Send can return raw JSON for custom script routes.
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

// Token returns the current bearer JWT or API key.
func (c *Client) Token() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

// SetToken stores a bearer token used on later REST and realtime calls.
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

// LoginAdmin authenticates a system admin and saves the returned token.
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

// Login authenticates an entity user and saves the returned token.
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

// Refresh rotates the entity JWT and saves the new token.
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

// Logout revokes the entity session and clears the stored token.
func (c *Client) Logout(ctx context.Context, entity string) error {
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/logout", nil, nil, nil, false)
	c.SetToken("")
	return err
}

// Verify returns the authenticated identity for the current token.
func (c *Client) Verify(ctx context.Context) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodGet, "/auth/verify", nil, nil, &data, false)
	return data, err
}

// ListOptions are query parameters for entity list calls.
type ListOptions struct {
	Limit  int
	After  string
	Filter any
	Sort   string
	Fields string
	Expand string
}

// ListPage is a paged entity list response.
type ListPage struct {
	ItemsCount int              `json:"items_count"`
	Limit      int              `json:"limit"`
	HasMore    bool             `json:"has_more"`
	Cursor     *string          `json:"cursor"`
	Items      []map[string]any `json:"items"`
}

// List returns one page of entity records.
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

// Get returns one entity record by id.
func (c *Client) Get(ctx context.Context, entity, id string) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodGet, "/entities/"+entity+"/"+id, nil, nil, &rec, false)
	return rec, err
}

// Create inserts an entity record from JSON.
func (c *Client) Create(ctx context.Context, entity string, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPost, "/entities/"+entity, nil, body, &rec, false)
	return rec, err
}

// Update patches an entity record by id.
func (c *Client) Update(ctx context.Context, entity, id string, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPatch, "/entities/"+entity+"/"+id, nil, body, &rec, false)
	return rec, err
}

// Delete removes an entity record by id.
func (c *Client) Delete(ctx context.Context, entity, id string) error {
	return c.Send(ctx, http.MethodDelete, "/entities/"+entity+"/"+id, nil, nil, nil, false)
}

// CreateSchema creates an entity schema. Admin token required.
func (c *Client) CreateSchema(ctx context.Context, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPost, "/schemas", nil, body, &rec, false)
	return rec, err
}

// ListSchemas returns all entity schemas.
func (c *Client) ListSchemas(ctx context.Context) (any, error) {
	var rec any
	err := c.Send(ctx, http.MethodGet, "/schemas", nil, nil, &rec, false)
	return rec, err
}

// GetSchema returns one schema by name or id.
func (c *Client) GetSchema(ctx context.Context, nameOrID string) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodGet, "/schemas/"+nameOrID, nil, nil, &rec, false)
	return rec, err
}

// UpdateSchema patches an entity schema.
func (c *Client) UpdateSchema(ctx context.Context, nameOrID string, body any) (map[string]any, error) {
	var rec map[string]any
	err := c.Send(ctx, http.MethodPatch, "/schemas/"+nameOrID, nil, body, &rec, false)
	return rec, err
}

// DeleteSchema removes an entity schema.
func (c *Client) DeleteSchema(ctx context.Context, nameOrID string) error {
	return c.Send(ctx, http.MethodDelete, "/schemas/"+nameOrID, nil, nil, nil, false)
}

// RuleCheckField describes an entity field offered to an access rule expression.
type RuleCheckField struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// RuleCheckRequest is the input for CheckRule.
type RuleCheckRequest struct {
	Expr string `json:"expr"`
	// Record allows @record, as file rules and the get, update, and delete entity rules do.
	Record bool `json:"record"`
	// Fields are suggested on @req.body and @record.
	Fields []RuleCheckField `json:"fields,omitempty"`
	// UserFields are suggested on @auth.user.
	UserFields []RuleCheckField `json:"userFields,omitempty"`
}

// RuleFix is a suggested replacement for a diagnostic range.
type RuleFix struct {
	Title       string `json:"title"`
	Start       int    `json:"start"`
	End         int    `json:"end"`
	Replacement string `json:"replacement"`
}

// RuleDiagnostic is one finding in a checked expression. Start and End are UTF-16 code unit offsets.
type RuleDiagnostic struct {
	Severity string   `json:"severity"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Start    int      `json:"start"`
	End      int      `json:"end"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Fix      *RuleFix `json:"fix"`
}

// RuleCatalogEntry documents a method or function available to expressions.
type RuleCatalogEntry struct {
	Name      string `json:"name"`
	Method    bool   `json:"method"`
	Signature string `json:"signature"`
	Receiver  string `json:"receiver"`
	Returns   string `json:"returns"`
	Doc       string `json:"doc"`
}

// RuleCheckResult is the outcome of CheckRule. Schema holds the context variables available to the expression.
type RuleCheckResult struct {
	Valid       bool               `json:"valid"`
	Diagnostics []RuleDiagnostic   `json:"diagnostics"`
	Catalog     []RuleCatalogEntry `json:"catalog"`
	Schema      map[string]any     `json:"schema"`
}

// CheckRule checks a custom access rule expression. Admin token required.
// Invalid expressions return Valid false with diagnostics, not an error.
func (c *Client) CheckRule(ctx context.Context, req RuleCheckRequest) (*RuleCheckResult, error) {
	var out RuleCheckResult
	if err := c.Send(ctx, http.MethodPost, "/rules/check", nil, req, &out, false); err != nil {
		return nil, err
	}
	return &out, nil
}

// Metrics returns the raw Prometheus text from GET /metrics.
func (c *Client) Metrics(ctx context.Context) (string, error) {
	var out string
	err := c.Send(ctx, http.MethodGet, "/metrics", nil, nil, &out, true)
	return out, err
}

// ListBackups lists stored backups.
func (c *Client) ListBackups(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/backups", nil, nil, &out, false)
	return out, err
}

// CreateBackup starts a backup job.
func (c *Client) CreateBackup(ctx context.Context, body any) (any, error) {
	if body == nil {
		body = map[string]any{}
	}
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/backups", nil, body, &out, false)
	return out, err
}

// GetBackup returns one backup by id.
func (c *Client) GetBackup(ctx context.Context, id string) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/backups/"+id, nil, nil, &out, false)
	return out, err
}

// Logs returns system logs. query may include limit and level.
func (c *Client) Logs(ctx context.Context, query url.Values) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/logs", query, nil, &out, false)
	return out, err
}

// CheckUpdate reports whether a server update is available.
func (c *Client) CheckUpdate(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/update", nil, nil, &out, false)
	return out, err
}

// ApplyUpdate applies a pending server update.
func (c *Client) ApplyUpdate(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/update", nil, nil, &out, false)
	return out, err
}

// ListAPIKeys lists system API keys.
func (c *Client) ListAPIKeys(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/api-keys", nil, nil, &out, false)
	return out, err
}

// CreateAPIKey creates a system API key.
func (c *Client) CreateAPIKey(ctx context.Context, body any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/api-keys", nil, body, &out, false)
	return out, err
}

// DeleteAPIKey deletes a system API key.
func (c *Client) DeleteAPIKey(ctx context.Context, id string) error {
	return c.Send(ctx, http.MethodDelete, "/sys/api-keys/"+id, nil, nil, nil, false)
}

// ListOAuthProviders lists registered OAuth providers.
func (c *Client) ListOAuthProviders(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/sys/oauth/providers", nil, nil, &out, false)
	return out, err
}

// CreateOAuthProvider registers an OAuth provider.
func (c *Client) CreateOAuthProvider(ctx context.Context, body any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/oauth/providers", nil, body, &out, false)
	return out, err
}

// PatchOAuthProvider updates an OAuth provider.
func (c *Client) PatchOAuthProvider(ctx context.Context, id string, body any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPatch, "/sys/oauth/providers/"+id, nil, body, &out, false)
	return out, err
}

// DeleteOAuthProvider removes an OAuth provider.
func (c *Client) DeleteOAuthProvider(ctx context.Context, id string) error {
	return c.Send(ctx, http.MethodDelete, "/sys/oauth/providers/"+id, nil, nil, nil, false)
}

// EnableEntityOAuth enables a provider on an auth entity.
func (c *Client) EnableEntityOAuth(ctx context.Context, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/oauth/entity-config", nil, body, &out, false)
	return out, err
}

// DisableEntityOAuth disables a provider on an auth entity.
func (c *Client) DisableEntityOAuth(ctx context.Context, body any) error {
	return c.Send(ctx, http.MethodDelete, "/sys/oauth/entity-config", nil, body, nil, false)
}

// GetSettings returns admin settings. SMTP password is masked.
func (c *Client) GetSettings(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodGet, "/sys/settings/config", nil, nil, &out, false)
	return out, err
}

// UpdateSettings patches admin settings. Omit smtp.password or send ******** to keep the stored secret.
func (c *Client) UpdateSettings(ctx context.Context, patch any) (map[string]any, error) {
	var out map[string]any
	err := c.Send(ctx, http.MethodPatch, "/sys/settings/config", nil, patch, &out, false)
	return out, err
}

// GetSetting returns one settings field from the fetched config.
func (c *Client) GetSetting(ctx context.Context, key string) (any, error) {
	cfg, err := c.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	return cfg[key], nil
}

// SetSetting patches a single settings field.
func (c *Client) SetSetting(ctx context.Context, key string, value any) (map[string]any, error) {
	return c.UpdateSettings(ctx, map[string]any{key: value})
}

// SmtpTest sends a test email with the stored SMTP settings.
func (c *Client) SmtpTest(ctx context.Context, email string) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/sys/settings/smtp/test", nil, map[string]string{"email": email}, &out, false)
	return out, err
}

// CreateMultipart creates a record with multipart fields and files.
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

// GetFullList follows cursors until every matching record is loaded.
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

// BatchCreate inserts many records and may return HTTP 207.
func (c *Client) BatchCreate(ctx context.Context, entity string, records any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/batch/entities/"+entity, nil, records, &out, false)
	return out, err
}

// BatchUpdate patches many records and may return HTTP 207.
func (c *Client) BatchUpdate(ctx context.Context, entity string, records any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPatch, "/batch/entities/"+entity, nil, records, &out, false)
	return out, err
}

// BatchDelete deletes many records by id and may return HTTP 207.
func (c *Client) BatchDelete(ctx context.Context, entity string, ids any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodDelete, "/batch/entities/"+entity, nil, ids, &out, false)
	return out, err
}

// UpdateMultipart patches a record with multipart fields and files.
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

// FileURL builds the download URL for an entity file.
func (c *Client) FileURL(entity, filename string) string {
	return c.apiURL("/files/" + url.PathEscape(entity) + "/" + url.PathEscape(filename))
}

// GetFile downloads an entity file body.
func (c *Client) GetFile(ctx context.Context, entity, filename string) ([]byte, error) {
	return c.getBytes(ctx, "/files/"+entity+"/"+filename)
}

// PatchFileRules updates per-file access rules.
func (c *Client) PatchFileRules(ctx context.Context, entity, filename string, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPatch, "/files/"+entity+"/"+filename, nil, body, &out, false)
	return out, err
}

// ListCustomFiles lists the custom @scripts file catalog.
func (c *Client) ListCustomFiles(ctx context.Context) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodGet, "/files", nil, nil, &out, false)
	return out, err
}

// UploadCustomFile uploads a file into the custom catalog.
func (c *Client) UploadCustomFile(ctx context.Context, filename string, content []byte) (map[string]any, error) {
	return c.sendMultipart(ctx, http.MethodPost, "/files", nil, map[string][]byte{"file": content})
}

// GetCustomFile downloads a custom catalog file.
func (c *Client) GetCustomFile(ctx context.Context, file string) ([]byte, error) {
	return c.getBytes(ctx, "/files/@scripts/"+file)
}

// PatchCustomFile updates custom catalog file metadata or rules.
func (c *Client) PatchCustomFile(ctx context.Context, file string, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPatch, "/files/@scripts/"+file, nil, body, &out, false)
	return out, err
}

// DeleteCustomFile deletes a custom catalog file.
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

// SubscribeSSE is a one-shot SSE reader. Prefer Subscribe for long-lived sessions.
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{URL: u, Status: resp.StatusCode, Message: fmt.Sprintf("status %d", resp.StatusCode)}
	}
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

// TokenExpiresSoon reports whether a JWT exp claim is within skew.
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

// AuthMethods lists enabled auth methods for an entity.
func (c *Client) AuthMethods(ctx context.Context, entity string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/methods", nil, nil, &data, false)
	return data, err
}

// RequestOTP sends a one-time login code.
func (c *Client) RequestOTP(ctx context.Context, entity, email string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/otp/request", nil, map[string]string{"email": email}, &data, false)
	return data, err
}

// LoginOTP completes OTP login and saves the token.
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

// RequestVerification emails a verification token.
func (c *Client) RequestVerification(ctx context.Context, entity, email string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/verify-email/request", nil, map[string]string{"email": email}, &data, false)
	return data, err
}

// ConfirmVerification confirms email with a POST token.
func (c *Client) ConfirmVerification(ctx context.Context, entity, token string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/verify-email", nil, map[string]string{"token": token}, &data, false)
	return data, err
}

// ConfirmVerificationGET confirms email with GET ?token= and returns the HTML body.
func (c *Client) ConfirmVerificationGET(ctx context.Context, entity, token string) (string, error) {
	q := url.Values{"token": {token}}
	var html string
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/verify-email", q, nil, &html, true)
	return html, err
}

// RequestPasswordReset emails a password-reset token.
func (c *Client) RequestPasswordReset(ctx context.Context, entity, email string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/password-reset/request", nil, map[string]string{"email": email}, &data, false)
	return data, err
}

// ConfirmPasswordReset sets a new password from a reset token.
func (c *Client) ConfirmPasswordReset(ctx context.Context, entity, token, password string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/password-reset", nil, map[string]string{"token": token, "password": password}, &data, false)
	return data, err
}

// PasswordResetURL builds the GET password-reset URL for a token.
func (c *Client) PasswordResetURL(entity, token string) string {
	return c.apiURL("/auth/"+entity+"/password-reset") + "?token=" + url.QueryEscape(token)
}

// OAuthAuthorizeURL builds the OAuth authorize URL, optionally with redirect_uri.
func (c *Client) OAuthAuthorizeURL(entity, provider, redirectURI string) string {
	u := c.apiURL("/auth/" + entity + "/oauth/authorize/" + provider)
	if redirectURI != "" {
		u += "?redirect_uri=" + url.QueryEscape(redirectURI)
	}
	return u
}

// OAuthProviders lists providers enabled for an auth entity.
func (c *Client) OAuthProviders(ctx context.Context, entity string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/oauth/providers", nil, nil, &data, false)
	return data, err
}

// OAuthAccounts lists OAuth accounts linked to the current user.
func (c *Client) OAuthAccounts(ctx context.Context, entity string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/oauth/accounts", nil, nil, &data, false)
	return data, err
}

// OAuthLink starts linking an OAuth provider to the current user.
func (c *Client) OAuthLink(ctx context.Context, entity, provider string) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/oauth/link/"+provider, nil, nil, &data, false)
	return data, err
}

// OAuthUnlink removes a linked OAuth provider.
func (c *Client) OAuthUnlink(ctx context.Context, entity, provider string) error {
	return c.Send(ctx, http.MethodDelete, "/auth/"+entity+"/oauth/link/"+provider, nil, nil, nil, false)
}

// ListEntityAPIKeys lists API keys for the current entity user. Admins see every key for the entity.
func (c *Client) ListEntityAPIKeys(ctx context.Context, entity string) (any, error) {
	return c.ListEntityAPIKeysForUser(ctx, entity, "")
}

// ListEntityAPIKeysForUser lists one user's API keys. Non-admin callers may only pass their own id.
// An empty userID applies no filter.
func (c *Client) ListEntityAPIKeysForUser(ctx context.Context, entity, userID string) (any, error) {
	var q url.Values
	if userID != "" {
		q = url.Values{"user_id": {userID}}
	}
	var data any
	err := c.Send(ctx, http.MethodGet, "/auth/"+entity+"/api-keys", q, nil, &data, false)
	return data, err
}

// CreateEntityAPIKey creates an API key for the current entity user. Admins must pass user_id in body.
func (c *Client) CreateEntityAPIKey(ctx context.Context, entity string, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/auth/"+entity+"/api-keys", nil, body, &data, false)
	return data, err
}

// DeleteEntityAPIKey deletes an entity-user API key.
func (c *Client) DeleteEntityAPIKey(ctx context.Context, entity, id string) error {
	return c.Send(ctx, http.MethodDelete, "/auth/"+entity+"/api-keys/"+id, nil, nil, nil, false)
}

// RefreshAdmin rotates the admin JWT and saves the new token.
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

// LogoutAdmin revokes the admin session and clears the stored token.
func (c *Client) LogoutAdmin(ctx context.Context) error {
	err := c.Send(ctx, http.MethodPost, "/sys/admins/logout", nil, nil, nil, false)
	c.SetToken("")
	return err
}

// SetupAdmin creates the first admin when the server is empty.
func (c *Client) SetupAdmin(ctx context.Context, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/admins/setup", nil, body, &data, false)
	return data, err
}

// ListAdmins lists system admins.
func (c *Client) ListAdmins(ctx context.Context) (any, error) {
	var data any
	err := c.Send(ctx, http.MethodGet, "/sys/admins", nil, nil, &data, false)
	return data, err
}

// GetAdmin returns one admin by id.
func (c *Client) GetAdmin(ctx context.Context, id string) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodGet, "/sys/admins/"+id, nil, nil, &data, false)
	return data, err
}

// CreateAdmin creates a system admin.
func (c *Client) CreateAdmin(ctx context.Context, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPost, "/sys/admins", nil, body, &data, false)
	return data, err
}

// UpdateAdmin patches a system admin.
func (c *Client) UpdateAdmin(ctx context.Context, id string, body any) (map[string]any, error) {
	var data map[string]any
	err := c.Send(ctx, http.MethodPatch, "/sys/admins/"+id, nil, body, &data, false)
	return data, err
}

// DeleteAdmin deletes a system admin.
func (c *Client) DeleteAdmin(ctx context.Context, id string) error {
	return c.Send(ctx, http.MethodDelete, "/sys/admins/"+id, nil, nil, nil, false)
}
