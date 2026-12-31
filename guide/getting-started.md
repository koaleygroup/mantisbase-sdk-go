# Go SDK

The Go SDK calls a running MantisBase server. It uses only the standard library.

The examples use a server at `http://localhost:7070`, an entity named `posts`, and an auth entity named `users`.

## Install

```bash
go get github.com/koaleygroup/mantisbase-sdk-go
```

You need Go 1.22 or later.

## Create a client

```go
package main

import (
	"context"
	"fmt"
	"log"

	mb "github.com/koaleygroup/mantisbase-sdk-go"
)

func main() {
	c := mb.New("http://localhost:7070")
	ctx := context.Background()

	page, err := c.List(ctx, "posts", mb.ListOptions{Limit: 10})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(page.Items), "posts")
}
```

The examples below leave out most error checks to stay short.

## Sign in

The client keeps the token and sends it with every request. It refreshes tokens that are about to expire.

```go
_, err := c.Login(ctx, "users", "user@example.com", "secret")

// Sign in as an admin to manage schemas and settings.
_, err = c.LoginAdmin(ctx, "admin@example.com", "secret")
```

To use an API key, call `c.SetToken("mb_sk_...")`. Call `c.Logout(ctx, "users")` to end a session.

## Work with records

```go
post, _ := c.Create(ctx, "posts", map[string]any{"title": "Hello", "status": "published"})
id := post["id"].(string)

same, _ := c.Get(ctx, "posts", id)
_, _ = c.Update(ctx, "posts", id, map[string]any{"title": "Hello again"})
_ = c.Delete(ctx, "posts", id)
```

## List and filter records

```go
opts := mb.ListOptions{
	Limit:  20,
	Filter: map[string]any{"status": "published"},
	Sort:   "-created",
}
page, _ := c.List(ctx, "posts", opts)

for _, post := range page.Items {
	fmt.Println(post["title"])
}

if page.HasMore && page.Cursor != nil {
	opts.After = *page.Cursor
	next, _ := c.List(ctx, "posts", opts)
	_ = next
}
```

## Upload files

```go
post, _ := c.CreateMultipart(ctx, "posts",
	map[string]string{"title": "With a file"},
	map[string][]byte{"attachment": []byte("hello")},
)
name := post["attachment"].(string)

url := c.FileURL("posts", name)
body, _ := c.GetFile(ctx, "posts", name)
```

## Listen for changes

```go
stop := c.Subscribe("posts", func(event string, data any) {
	fmt.Println(event, data)
})

// Later, to stop listening:
stop()
```

`Subscribe` uses server-sent events. `SubscribeWS` uses a WebSocket. `CloseRealtime` closes every open connection.

## Handle errors

When the server rejects a request, the error is an `*mb.APIError`.

```go
_, err := c.Get(ctx, "posts", "missing")
if apiErr, ok := err.(*mb.APIError); ok {
	fmt.Println(apiErr.Status, apiErr.Error())
}
```

## Call custom routes

Pass `true` as the last argument of `Send` to read the response body as it is. This suits routes defined in server scripts.

```go
var result map[string]any
err := c.Send(ctx, "GET", "/api/v1/custom/health", nil, nil, &result, true)
```
