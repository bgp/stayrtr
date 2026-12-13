package e2e

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// settle is how long to wait after SIGHUP before asking the server for
// its data. The server re-reads a local file at once on SIGHUP, so this
// is generous; it keeps a reload that changes nothing (a repeated set)
// from landing after the test has moved on.
const settle = 100 * time.Millisecond

// buildStayRTR builds ./cmd/stayrtr from the module this file is in.
func buildStayRTR(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Dir(filepath.Dir(file))
	bin := filepath.Join(t.TempDir(), "stayrtr")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/stayrtr")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/stayrtr in %s: %v\n%s", root, err, out)
	}
	return bin
}

// server is a running stayrtr process fed from a JSON file.
type server struct {
	t         *testing.T
	cmd       *exec.Cmd
	addr      string
	cacheFile string
	logFile   string
	exited    chan struct{}
}

// startServer starts stayrtr on a free local port with an empty data
// file, and stops it when the test ends.
func startServer(t *testing.T, bin string) *server {
	t.Helper()
	dir := t.TempDir()
	s := &server{
		t:         t,
		cacheFile: filepath.Join(dir, "rpki.json"),
		logFile:   filepath.Join(dir, "stayrtr.log"),
		exited:    make(chan struct{}),
	}
	s.writeCache(nil)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = l.Addr().String()
	l.Close()

	logf, err := os.Create(s.logFile)
	if err != nil {
		t.Fatal(err)
	}
	s.cmd = exec.Command(bin,
		"-bind", s.addr,
		"-cache", s.cacheFile,
		"-checktime=false",
		"-metrics.addr", "",
		"-refresh", "3600", // only SIGHUP reloads
		"-loglevel", "debug",
	)
	s.cmd.Stdout = logf
	s.cmd.Stderr = logf
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		s.cmd.Wait()
		logf.Close()
		close(s.exited)
	}()
	t.Cleanup(func() {
		s.cmd.Process.Kill()
		<-s.exited
	})

	// Wait for the RTR listener.
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", s.addr, time.Second)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case <-s.exited:
			t.Fatalf("stayrtr exited during startup:\n%s", s.logTail(30))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("stayrtr not listening on %s after 10s:\n%s", s.addr, s.logTail(30))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The SIGHUP handler is installed just after the listener starts; a
	// SIGHUP before that would kill the process.
	time.Sleep(300 * time.Millisecond)
	return s
}

type roaJSON struct {
	Prefix    string `json:"prefix"`
	MaxLength uint8  `json:"maxLength"`
	ASN       uint32 `json:"asn"`
}

type cacheJSON struct {
	Metadata struct {
		Buildtime string `json:"buildtime"`
	} `json:"metadata"`
	ROAs []roaJSON `json:"roas"`
}

// writeCache replaces the data file with vrps. It writes a new file and
// renames it, so the server never reads half a file.
func (s *server) writeCache(vrps []vrp) {
	s.t.Helper()
	var c cacheJSON
	c.Metadata.Buildtime = time.Now().UTC().Format(time.RFC3339)
	c.ROAs = []roaJSON{} // "roas": [] rather than null
	for _, v := range vrps {
		c.ROAs = append(c.ROAs, roaJSON{v.Prefix.String(), v.MaxLen, v.ASN})
	}
	data, err := json.Marshal(c)
	if err != nil {
		s.t.Fatal(err)
	}
	tmp := s.cacheFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Rename(tmp, s.cacheFile); err != nil {
		s.t.Fatal(err)
	}
}

// load writes vrps as the data file and tells the server to re-read it.
func (s *server) load(vrps []vrp) {
	s.t.Helper()
	s.writeCache(vrps)
	if err := s.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		s.t.Fatalf("SIGHUP: %v", err)
	}
	time.Sleep(settle)
}

// logTail returns the last n lines the server logged.
func (s *server) logTail(n int) string {
	data, _ := os.ReadFile(s.logFile)
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
