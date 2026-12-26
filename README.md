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
  h, _ := c.Health(context.Background())
  fmt.Println(h["status"])
  _, _ = c.LoginAdmin(context.Background(), "admin@example.com", "secret")
  page, _ := c.List(context.Background(), "posts", mb.ListOptions{Limit: 20})
  fmt.Println(len(page.Items))
}
```

HTTP uses `net/http`. Custom script routes: `Send(..., raw=true)`.

## Tests

```bash
go test ./...
go test -tags=integration ./...
```

## License

MIT
