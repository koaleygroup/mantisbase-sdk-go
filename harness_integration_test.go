//go:build integration

package mantisbase

import (
	"archive/zip"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type harness struct {
	baseURL       string
	adminEmail    string
	adminPassword string
	cmd           *exec.Cmd
	dir           string
}

func platformAsset(tag string) string {
	arch := runtime.GOARCH
	switch runtime.GOOS {
	case "linux":
		if arch == "arm64" {
			return fmt.Sprintf("mantisbase_%s_linux-aarch64.zip", tag)
		}
		return fmt.Sprintf("mantisbase_%s_linux-x86_64.zip", tag)
	case "darwin":
		return fmt.Sprintf("mantisbase_%s_darwin-aarch64.zip", tag)
	case "windows":
		if arch == "arm64" {
			return fmt.Sprintf("mantisbase_%s_windows-aarch64.zip", tag)
		}
		return fmt.Sprintf("mantisbase_%s_windows-x86_64.zip", tag)
	default:
		return ""
	}
}

func startHarness(t *testing.T, disableScripting bool) *harness {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	var bin string
	if override := os.Getenv("MB_TEST_BIN"); override != "" {
		bin = filepath.Join(binDir, "mantisbase")
		in, err := os.Open(override)
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(out, in)
		_ = in.Close()
		_ = out.Close()
	} else {
		tag := os.Getenv("MB_TEST_VERSION")
		if tag == "" {
			tag = "v0.5.0-alpha.2"
		}
		asset := platformAsset(tag)
		url := fmt.Sprintf("https://github.com/allankoechke/mantisbase/releases/download/%s/%s", tag, asset)
		zipPath := filepath.Join(dir, asset)
		if err := downloadFile(url, zipPath); err != nil {
			t.Fatal(err)
		}
		if err := unzip(zipPath, binDir); err != nil {
			t.Fatal(err)
		}
		bin = findBinary(t, binDir)
	}
	_ = os.Chmod(bin, 0o755)
	data := filepath.Join(dir, "data")
	scripts := filepath.Join(dir, "scripts")
	migrations := filepath.Join(dir, "migrations")
	public := filepath.Join(dir, "public")
	for _, p := range []string{data, scripts, migrations, public} {
		_ = os.MkdirAll(p, 0o755)
	}
	copyTree(t, filepath.Join("tests", "integration", "scripts"), scripts)
	if !disableScripting {
		copyTree(t, filepath.Join("tests", "integration", "migrations"), migrations)
	}
	env := append(os.Environ(), "MB_JWT_SECRET=sdk-integration-test-secret-key-32b")
	add := exec.Command(bin, "--data-dir", data, "admins", "--add", "admin@example.com", "sdk-test-password-1")
	add.Env = env
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("admins: %v %s", err, out)
	}
	port := freePort(t)
	args := []string{"--data-dir", data, "--scripts-dir", scripts, "--migrations-dir", migrations, "--public-dir", public}
	if disableScripting {
		args = append(args, "--disable-scripting")
	}
	args = append(args, "serve", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port), "--skip-admin-setup")
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &harness{
		baseURL:       fmt.Sprintf("http://127.0.0.1:%d", port),
		adminEmail:    "admin@example.com",
		adminPassword: "sdk-test-password-1",
		cmd:           cmd,
		dir:           dir,
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	waitOK(t, h.baseURL+"/api/v1/health")
	if !disableScripting {
		waitOK(t, h.baseURL+"/api/v1/custom/health")
	}
	return h
}

func downloadFile(url, dest string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

func unzip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		path := filepath.Join(dest, f.Name)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(path, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, f.Mode())
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func findBinary(t *testing.T, root string) string {
	t.Helper()
	var found string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if info.Name() == "mantisbase" || info.Name() == "mantisbase.exe" {
			found = path
		}
		return nil
	})
	if found == "" {
		t.Fatal("mantisbase binary not found")
	}
	return found
}

func copyTree(t *testing.T, src, dest string) {
	t.Helper()
	_ = filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dest, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitOK(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", url)
}

func liveEnabled() bool {
	return os.Getenv("MB_TEST_BIN") != "" || os.Getenv("MB_INTEGRATION") == "1"
}

func skipUnlessLive(t *testing.T) {
	t.Helper()
	if !liveEnabled() {
		t.Skip("set MB_TEST_BIN or MB_INTEGRATION=1")
	}
}

func apiErrStatus(err error) int {
	if e, ok := err.(*APIError); ok {
		return e.Status
	}
	return 0
}

func containsAction(events []any, actions ...string) bool {
	for _, ev := range events {
		rec, _ := ev.(map[string]any)
		if rec == nil {
			continue
		}
		action, _ := rec["action"].(string)
		for _, want := range actions {
			if action == want {
				return true
			}
		}
	}
	return false
}

func stringify(v any) string {
	return strings.TrimSpace(fmt.Sprint(v))
}
