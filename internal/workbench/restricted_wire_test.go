package workbench

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/vivaui/viva/gfx"
	"golang.org/x/crypto/ssh"
	"motty/internal/sftpclient"
	"motty/internal/sshconn"
)

// Observe each request at the receiving end. No shell interpreter runs here.
func TestRestrictedTerminalAndSFTP(t *testing.T) {
	t.Run("upload", func(t *testing.T) { restrictedWire(t, true, false) })
	t.Run("subsystem-refused", func(t *testing.T) { restrictedWire(t, true, true) })
	t.Run("probes-refused-only", func(t *testing.T) { restrictedWire(t, false, false) })
}

type restrictedFS struct {
	sftp.Handlers
	t     *testing.T
	reads atomic.Int32
}

func (fs *restrictedFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	fs.reads.Add(1)
	fs.t.Logf("identity Get %s", r.Filepath)
	return strings.NewReader("fixture-id\n"), nil
}

func restrictedWire(t *testing.T, restricted, refuse bool) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-OpenSSH_9.6"}
	cfg.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(12 * time.Second)
	var wg sync.WaitGroup
	var dials, subsystems, shells atomic.Int32
	fs := &restrictedFS{Handlers: sftp.InMemHandler(), t: t}
	handlers := fs.Handlers
	handlers.FileGet = fs
	const manual = "manual paste\r"
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			if dials.Add(1) > 1 {
				raw.Close()
				t.Error("unexpected second connection")
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer raw.Close()
				raw.SetDeadline(deadline)
				server, chans, globals, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					t.Error(err)
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(globals)
				for next := range chans {
					if next.ChannelType() != "session" {
						t.Error("unexpected forwarding")
						next.Reject(ssh.Prohibited, "disabled")
						continue
					}
					ch, reqs, err := next.Accept()
					if err != nil {
						t.Error(err)
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer ch.Close()
						for req := range reqs {
							switch req.Type {
							case "pty-req":
								req.Reply(true, nil)
							case "shell":
								shells.Add(1)
								req.Reply(true, nil)
								io.WriteString(ch, "fixture$ ")
								input := make([]byte, len(manual))
								if _, err := io.ReadFull(ch, input); err != nil || string(input) != manual {
									t.Errorf("unexpected PTY input (%d bytes), %v", len(input), err)
									return
								}
								io.WriteString(ch, "received")
								if n, _ := io.Copy(io.Discard, ch); n != 0 {
									t.Errorf("extra PTY bytes: %d", n)
								}
								return
							case "subsystem":
								var msg struct{ Name string }
								if ssh.Unmarshal(req.Payload, &msg) != nil || msg.Name != "sftp" {
									t.Error("unexpected subsystem")
									req.Reply(false, nil)
									return
								}
								subsystems.Add(1)
								req.Reply(!refuse, nil)
								if refuse {
									return
								}
								srv := sftp.NewRequestServer(ch, handlers)
								defer srv.Close()
								if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
									t.Error(err)
								}
								return
							default:
								t.Errorf("unexpected SSH request %q", req.Type)
								req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	defer func() {
		listener.Close()
		wg.Wait()
		wantReads := int32(0)
		if !restricted {
			wantReads = 7
		}
		if fs.reads.Load() != wantReads {
			t.Errorf("identity reads=%d, want %d", fs.reads.Load(), wantReads)
		}
		if dials.Load() != 1 || shells.Load() != 1 || subsystems.Load() != 1 {
			t.Errorf("dials=%d shells=%d subsystems=%d", dials.Load(), shells.Load(), subsystems.Load())
		}
	}()
	conn := realConn{sshconn.Dial(sshconn.Config{Host: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), User: "fixture", KnownHostsPath: filepath.Join(t.TempDir(), "hosts"), IdentityFiles: []string{}, Restricted: restricted, ProbesRefused: !restricted, PrimaryShell: true})}
	defer conn.Close()
	wait := func(ready func() bool) {
		t.Helper()
		for !ready() {
			if time.Now().After(deadline) {
				t.Fatal("timeout")
			}
			time.Sleep(time.Millisecond)
		}
	}
	wait(func() bool {
		status := conn.Status()
		switch status.Phase {
		case sshconn.PhaseHostKeyPrompt:
			conn.TrustHostKey(false)
		case sshconn.PhaseConnected:
			return true
		case sshconn.PhaseClosed, sshconn.PhaseFailed:
			t.Fatal(status.Err)
		}
		return false
	})
	tr := newTerminal(80, 24)
	state := &State{sessions: []Session{{ID: 1, conn: conn, term: tr, phase: sshconn.PhaseConnected, serverVersion: conn.Status().ServerVersion, restricted: restricted}}}
	state.ai.inbox = &aiInbox{}
	s := &state.sessions[0]
	s.host = Host{Protocol: protocolSSH, Restricted: true, LoginCommand: "should-not-run", AgentForward: true, ForwardX11: true, IdleKeepAlive: time.Minute}
	if !restricted {
		s.host = Host{Protocol: protocolSSH, ProbesRefused: true}
	}
	state.openShell(s)
	wait(func() bool { state.collectShell(s); return tr.opening == nil })
	if tr.shell == nil {
		t.Fatal("missing manual shell")
	}
	defer tr.shell.Close()
	var output []byte
	wait(func() bool { output = tr.shell.Drain(output); return strings.Contains(string(output), "fixture$") })
	tr.screen.Write(output)
	if tr.integrated {
		// The UI normally advances the asynchronous probe. Let the baseline
		// resolve its refusal before measuring the first actual keystroke.
		wait(func() bool {
			for _, f := range state.ai.inbox.take(nil) {
				f(state)
			}
			return len(tr.injection.result) != 0
		})
		state.advanceInjection(s, tr.injection.since+injectionGrace+time.Millisecond)
	}
	if restricted && (tr.integrated || tr.initializing() || tr.idleInterval != 0 || subsystems.Load() != 0) {
		t.Fatal("unexpected startup action")
	}
	if restricted {
		if tr.shell.Write([]byte("auto")) || tr.send([]byte("auto")) || tr.sendAssistant([]byte("auto")) || tr.sendIdleKeepAlive([]byte("auto")) {
			t.Fatal("programmatic write accepted")
		}
		if _, err := conn.RunCommand(t.Context(), "true", 64); err == nil {
			t.Fatal("exec accepted")
		}
		if _, err := conn.OpenShell(sshconn.ShellConfig{ManualTerminal: true, Command: "true"}); !errors.Is(err, sshconn.ErrRestricted) {
			t.Fatalf("command PTY: %v", err)
		}
		if _, err := conn.OpenSCP(); !errors.Is(err, sshconn.ErrRestricted) {
			t.Fatalf("scp: %v", err)
		}
		if _, err := conn.OpenSudoSFTP(""); !errors.Is(err, sshconn.ErrRestricted) {
			t.Fatalf("sudo: %v", err)
		}
	}
	if !state.manualText(s, []byte("manual ")) {
		t.Fatal("manual input rejected")
	}
	if ok, _ := state.pasteTerminal(s, "paste"); !ok {
		t.Fatal("paste rejected")
	}
	state.terminalEnter(s, gfx.KeyEvent{Key: gfx.KeyEnter})
	wait(func() bool { output = tr.shell.Drain(output); return strings.Contains(string(output), "received") })
	if refuse {
		_, err := openRemoteFiles(conn, transferAuto)
		if !sftpclient.IsSubsystemRefused(err) {
			t.Fatalf("expected SFTP refusal without fallback: %v", err)
		}
		return
	}
	state.openSFTP(s)
	if s.files == nil || s.files.worker == nil {
		t.Fatal("SFTP panel did not open")
	}
	worker := s.files.worker
	defer func() { worker.Close(); <-worker.Done() }()
	checkResult := func(queued bool, op sftpclient.Operation) {
		t.Helper()
		if !queued {
			t.Fatal("operation not queued")
		}
		select {
		case result := <-worker.Results():
			if result.Operation != op || result.Err != nil {
				t.Fatalf("operation %d: %v", result.Operation, result.Err)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("SFTP timeout")
		}
	}
	checkResult(true, sftpclient.OperationList) // queued by openSFTP
	content := bytes.Repeat([]byte("restricted upload\n"), 4096)
	local := filepath.Join(t.TempDir(), "upload.txt")
	if err := os.WriteFile(local, content, 0600); err != nil {
		t.Fatal(err)
	}
	checkResult(worker.Upload(local, "/upload.txt"), sftpclient.OperationUpload)
	// Verify the server's own storage without issuing a client read.
	check := sftp.NewRequest("Get", "/upload.txt")
	check.Flags = 1 // SSH_FXF_READ for the fixture's direct server-side check
	file, err := fs.FileGet.Fileread(check)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(content))
	if n, err := file.ReadAt(got, 0); n != len(content) || err != nil || !bytes.Equal(got, content) {
		t.Fatalf("upload mismatch (%d bytes, %v)", n, err)
	}
}
