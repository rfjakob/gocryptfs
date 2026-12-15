package fusefrontend_reverse

// This file is named "xattr_unit_test.go" because there is also a
// "xattr_test.go" in the tests/reverse package.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v3/fs"
	"github.com/hanwen/go-fuse/v3/fuse"

	"golang.org/x/sys/unix"

	"github.com/rfjakob/gocryptfs/v2/internal/contentenc"
	"github.com/rfjakob/gocryptfs/v2/internal/cryptocore"
	"github.com/rfjakob/gocryptfs/v2/internal/fusefrontend"
	"github.com/rfjakob/gocryptfs/v2/internal/nametransform"
)

func newTestFS(args fusefrontend.Args) *RootNode {
	key := make([]byte, cryptocore.KeyLen)
	cCore := cryptocore.New(key, cryptocore.BackendAESSIV, contentenc.DefaultIVBits, true)
	cEnc := contentenc.New(cCore, contentenc.DefaultBS)
	n := nametransform.New(cCore.EMECipher, true, 0, true, nil, false)
	rn := NewRootNode(args, cEnc, n)
	oneSecond := time.Second
	options := &fs.Options{
		EntryTimeout: &oneSecond,
		AttrTimeout:  &oneSecond,
	}
	fs.NewNodeFS(rn, options)
	return rn
}

// Reading xattrs from a symlink must work. On Darwin this needs O_SYMLINK,
// O_NOFOLLOW gives us ELOOP.
func TestXattrSymlink(t *testing.T) {
	pDir := t.TempDir()
	pLink := filepath.Join(pDir, "lnk")
	if err := os.Symlink("target", pLink); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lsetxattr(pLink, "user.foo", []byte("bar"), 0); err != nil {
		t.Skipf("symlink xattrs are not supported here: %v", err)
	}
	rn := newTestFS(fusefrontend.Args{Cipherdir: pDir, PlaintextNames: true})
	ch, errno := rn.Lookup(context.TODO(), "lnk", &fuse.EntryOut{})
	if errno != 0 {
		t.Fatal(errno)
	}
	rn.AddChild("lnk", ch, false)
	n := ch.Operations().(*Node)

	dest := make([]byte, 1024)
	sz, errno := n.Listxattr(context.TODO(), dest)
	if errno != 0 {
		t.Errorf("Listxattr: %v", errno)
	} else if sz == 0 {
		t.Error("Listxattr returned an empty list")
	}

	cAttr, err := rn.encryptXattrName("user.foo")
	if err != nil {
		t.Fatal(err)
	}
	if _, errno := n.Getxattr(context.TODO(), cAttr, dest); errno != 0 {
		t.Errorf("Getxattr: %v", errno)
	}
}
