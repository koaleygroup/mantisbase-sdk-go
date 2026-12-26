//go:build integration

package mantisbase

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLiveHealth(t *testing.T) {
	bin := os.Getenv("MB_TEST_BIN")
	if bin == "" {
		t.Skip("MB_TEST_BIN not set")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	_ = os.MkdirAll(data, 0o755)
	cmdAdd := exec.Command(bin, "--data-dir", data, "admins", "--add", "admin@example.com", "sdk-test-password-1")
	cmdAdd.Env = append(os.Environ(), "MB_JWT_SECRET=sdk-integration-test-secret-key-32b")
	if out, err := cmdAdd.CombinedOutput(); err != nil {
		t.Fatalf("admins: %v %s", err, out)
	}
	serve := exec.Command(bin, "--data-dir", data, "serve", "--host", "127.0.0.1", "--port", "18093", "--skip-admin-setup")
	serve.Env = cmdAdd.Env
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	defer serve.Process.Kill()
	c := New("http://127.0.0.1:18093")
	deadline := time.Now().Add(20 * time.Second)
	for {
		h, err := c.Health(context.Background())
		if err == nil && h["status"] == "OK" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("health: %v %#v", err, h)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
