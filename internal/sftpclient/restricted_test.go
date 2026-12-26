package sftpclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"motty/internal/sshconn"
)

func TestRestrictedWorkerUploads(t *testing.T) {
	worker, root := newProtocolWorkerOn(t, nil, func(r remote) Remote { return &restrictedRemote{backend: r} })
	mkdir := requireQueuedResult(t, worker.CreateDirectory("incoming"), worker, OperationCreateDirectory)
	if mkdir.Err != nil {
		t.Fatal(mkdir.Err)
	}
	payload := bytes.Repeat([]byte("restricted-upload\n"), 4096)
	local := filepath.Join(t.TempDir(), "source.txt")
	if err := os.WriteFile(local, payload, 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"notes.txt", strings.Repeat("x", 243)} {
		dst := "incoming/" + name
		result := requireQueuedResult(t, worker.Upload(local, dst), worker, OperationUpload)
		if result.Err != nil || result.Bytes != int64(len(payload)) {
			t.Fatalf("upload: %v, %d bytes", result.Err, result.Bytes)
		}
		if got, err := os.ReadFile(filepath.Join(root, dst)); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("upload changed bytes: %v", err)
		}
	}
	listed := requireQueuedResult(t, worker.List("incoming"), worker, OperationList)
	if listed.Err != nil || len(listed.Entries) != 2 {
		t.Fatalf("listing: %v, %d entries", listed.Err, len(listed.Entries))
	}
	failed := requireQueuedResult(t, worker.Upload(local, "missing/file"), worker, OperationUpload)
	if failed.Err == nil {
		t.Fatal("reported a failed upload as successful")
	}
	const target = "incoming/notes.txt"
	for _, op := range []struct {
		kind Operation
		run  func() bool
	}{
		{OperationDownload, func() bool { return worker.Download(target, filepath.Join(t.TempDir(), "copy")) }},
		{OperationCreateFile, func() bool { return worker.CreateFile("incoming/new") }},
		{OperationRename, func() bool { return worker.Rename(target, "incoming/other") }},
		{OperationRemoveFile, func() bool { return worker.RemoveFile(target) }},
		{OperationChmod, func() bool { return worker.Chmod(target, 0777) }},
	} {
		result := requireQueuedResult(t, op.run(), worker, op.kind)
		if result.Err == nil {
			t.Errorf("operation %d reported success", op.kind)
		}
	}
	if got, err := os.ReadFile(filepath.Join(root, target)); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("refused operation changed target: %v", err)
	}
}

func TestRestrictedStageIsPrivateToUpload(t *testing.T) {
	r := &restrictedRemote{partial: ".part", final: "file"}
	for _, err := range []error{r.Rename("other", "file"), r.Rename(".part", "other"), r.PosixRename("file", "other"), r.Chmod("file", 0777), r.Remove("file"), WriteFile(r, "file", nil, true)} {
		if !errors.Is(err, sshconn.ErrRestricted) {
			t.Errorf("operation was not refused: %v", err)
		}
	}
	if _, err := r.OpenTransferFile(".part", os.O_RDWR); !errors.Is(err, sshconn.ErrRestricted) {
		t.Fatal(err)
	}
}
