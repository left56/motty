package sftpclient

import (
	"context"
	"io"
	"os"

	"golang.org/x/crypto/ssh"
	"motty/internal/sshconn"
)

// OpenRestricted opens only the SFTP subsystem on the authenticated connection.
// Keep the backend private: embedding it would promote every new SFTP method.
func OpenRestricted(ctx context.Context, client *ssh.Client, alive func() bool) (Remote, error) {
	opened, err := OpenWithin(ctx, client)
	if err != nil {
		return nil, err
	}
	r, ok := opened.(remote)
	if !ok {
		_ = opened.Close()
		return nil, sshconn.ErrRestricted
	}
	return &restrictedRemote{backend: r, alive: alive}, nil
}

type restrictedRemote struct {
	backend remote
	alive   func() bool
	// Only set on the upload worker's private copy, after conflict checks.
	partial, final string
}

var _ transferRemote = (*restrictedRemote)(nil)

func (r *restrictedRemote) Alive() bool            { return (r.alive == nil || r.alive()) && r.backend.Alive() }
func (r *restrictedRemote) Close() error           { return r.backend.Close() }
func (r *restrictedRemote) Getwd() (string, error) { return r.backend.Getwd() }
func (r *restrictedRemote) ReadDir(path string) ([]os.FileInfo, error) {
	return r.backend.ReadDir(path)
}
func (r *restrictedRemote) Lstat(path string) (os.FileInfo, error) { return r.backend.Lstat(path) }
func (r *restrictedRemote) Mkdir(path string) error                { return r.backend.Mkdir(path) }
func (r *restrictedRemote) HasExtension(name string) (string, bool) {
	return r.backend.HasExtension(name)
}
func (*restrictedRemote) Open(string) (io.ReadCloser, error) { return nil, sshconn.ErrRestricted }
func (*restrictedRemote) Remove(string) error                { return sshconn.ErrRestricted }

// An upload can only write its own stage and commit it to its chosen target.
// The server also enforces write-only access on the returned handle. A resume
// that would need to read a prefix, or a fallback that moves an existing file
// aside, must fail instead of silently expanding these permissions.
func (r *restrictedRemote) OpenTransferFile(path string, flags int) (TransferFile, error) {
	if r.partial == "" || path != r.partial || flags&os.O_WRONLY == 0 || flags&os.O_RDWR != 0 {
		return nil, sshconn.ErrRestricted
	}
	return r.backend.OpenTransferFile(path, flags)
}
func (r *restrictedRemote) Chmod(path string, mode os.FileMode) error {
	if r.partial == "" || path != r.partial {
		return sshconn.ErrRestricted
	}
	return r.backend.Chmod(path, mode)
}
func (r *restrictedRemote) Rename(from, to string) error {
	if r.partial == "" || from != r.partial || to != r.final {
		return sshconn.ErrRestricted
	}
	return r.backend.Rename(from, to)
}
func (r *restrictedRemote) PosixRename(from, to string) error {
	if r.partial == "" || from != r.partial || to != r.final {
		return sshconn.ErrRestricted
	}
	return r.backend.PosixRename(from, to)
}
