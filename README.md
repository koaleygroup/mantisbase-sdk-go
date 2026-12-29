# MantisBase Go SDK

Official Go HTTP SDK for [MantisBase](https://github.com/allankoechke/mantisbase).

```bash
go get github.com/koaleygroup/mantisbase-sdk-go
```

```go
package main

import (
	"context"
	"fmt"
	mb "github.com/koaleygroup/mantisbase-sdk-go"
)

func main() {
	c := mb.New("http://localhost:7070")
	ctx := context.Background()

	_, _ = c.LoginAdmin(ctx, "admin@example.com", "secret")
	_, _ = c.Login(ctx, "users", "user@example.com", "secret")
	_, _ = c.Refresh(ctx, "users")

	page, _ := c.List(ctx, "posts", mb.ListOptions{Limit: 20, Filter: map[string]any{"status": "published"}, Expand: "author"})
	fmt.Println(len(page.Items))

	created, _ := c.CreateMultipart(ctx, "posts", map[string]string{"title": "Hello"}, map[string][]byte{"image": []byte("hello")})
	_, _ = c.GetFile(ctx, "posts", fmt.Sprint(created["image"]))

	settings, _ := c.GetSettings(ctx)
	_, _ = c.SetSetting(ctx, "orgName", settings["orgName"])

	c.Subscribe("posts", func(event string, data any) { fmt.Println(event, data) })
	_, _ = c.SubscribeWS("posts", func(data any) { fmt.Println(data) })
	_, _ = c.CreateChannel(ctx, map[string]any{"name": "room", "subscribe": "public"})
	c.Subscribe("ch:room", func(event string, data any) { fmt.Println(data) })
	_, _ = c.PublishChannel(ctx, "room", map[string]any{"text": "hello"})

	// Admin only
	_, _ = c.ListChannels(ctx)
	_, _ = c.CheckRule(ctx, mb.RuleCheckRequest{Expr: "@auth.id == @req.body.owner"})
	_, _ = c.ListEntityAPIKeysForUser(ctx, "users", "USER_ID")

	var script map[string]any
	_ = c.Send(ctx, "GET", "/api/v1/custom/health", nil, nil, &script, true)
}
```

HTTP uses `net/http` and a stdlib RFC 6455 WebSocket client. Tokens that expire within 30 seconds refresh automatically. Custom script routes should call `Send` with `raw=true`.

## Docs

```bash
mkdir -p docs
go doc -all . > docs/api.txt
```

## Tests

```bash
go test ./...
MB_INTEGRATION=1 go test -tags=integration ./...
```

`MB_TEST_VERSION` pins the GitHub Release tag (default `v0.5.0-alpha.2`). `MB_TEST_BIN` can point at a local binary. Unit tests mock HTTP and cover each exported method with a success case and a main HTTP failure. Integration tests download a release unless `MB_TEST_BIN` is set.

## License

MIT
