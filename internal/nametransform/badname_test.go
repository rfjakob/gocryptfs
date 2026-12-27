package nametransform

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// openTempDirfd creates a temporary directory and returns an fd for it.
func openTempDirfd(t *testing.T) (dir string, dirfd int) {
	t.Helper()
	dir = t.TempDir()
	dirfd, err := syscall.Open(dir, syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open %q: %v", dir, err)
	}
	t.Cleanup(func() { syscall.Close(dirfd) })
	return dir, dirfd
}

// TestEncryptAndHashBadNameLong checks that a badname whose reconstructed
// ciphertext name is longer than longNameMax is looked up under its
// "gocryptfs.longname.*" hash, which is how it is stored on disk.
func TestEncryptAndHashBadNameLong(t *testing.T) {
	n := newLognamesTestInstance(0)
	iv := make([]byte, 16)

	// Long enough that the ciphertext of plainPart plus badPart exceeds
	// longNameMax, while the plaintext name stays below NameMax.
	plainPart := strings.Repeat("a", 150)
	badPart := strings.Repeat("b", 42)

	cPart, err := n.EncryptName(plainPart, iv)
	if err != nil {
		t.Fatal(err)
	}
	cFullName := cPart + badPart
	if len(cFullName) <= n.longNameMax {
		t.Fatalf("setup: cFullName is %d bytes, must be over longNameMax=%d",
			len(cFullName), n.longNameMax)
	}
	hashedName := n.HashLongName(cFullName)

	dir, dirfd := openTempDirfd(t)
	if err := os.WriteFile(filepath.Join(dir, hashedName), nil, 0600); err != nil {
		t.Fatal(err)
	}

	badName := plainPart + badPart + BadnameSuffix
	if len(badName) > NameMax {
		t.Fatalf("setup: badName is %d bytes, over NameMax=%d", len(badName), NameMax)
	}
	got, err := n.EncryptAndHashBadName(badName, iv, dirfd)
	if err != nil {
		t.Fatalf("EncryptAndHashBadName(%d-byte badname): %v", len(badName), err)
	}
	if got != hashedName {
		t.Errorf("got %q, want %q", got, hashedName)
	}
}

// TestEncryptAndHashBadNameShort covers the same lookup for a name that is
// short enough to be stored unhashed.
func TestEncryptAndHashBadNameShort(t *testing.T) {
	n := newLognamesTestInstance(0)
	iv := make([]byte, 16)

	plainPart := "short"
	badPart := strings.Repeat("b", 4)

	cPart, err := n.EncryptName(plainPart, iv)
	if err != nil {
		t.Fatal(err)
	}
	cFullName := cPart + badPart
	if len(cFullName) > n.longNameMax {
		t.Fatalf("setup: cFullName is %d bytes, must not exceed longNameMax=%d",
			len(cFullName), n.longNameMax)
	}

	dir, dirfd := openTempDirfd(t)
	if err := os.WriteFile(filepath.Join(dir, cFullName), nil, 0600); err != nil {
		t.Fatal(err)
	}

	got, err := n.EncryptAndHashBadName(plainPart+badPart+BadnameSuffix, iv, dirfd)
	if err != nil {
		t.Fatalf("EncryptAndHashBadName: %v", err)
	}
	if got != cFullName {
		t.Errorf("got %q, want %q", got, cFullName)
	}
}

// TestEncryptAndHashBadNameUndecryptableLong covers a cipher name that does not
// decrypt at all. The plaintext view then shows the cipher name itself, and with
// a low -longnamemax that name is stored hashed on disk.
func TestEncryptAndHashBadNameUndecryptableLong(t *testing.T) {
	n := newLognamesTestInstance(62)
	iv := make([]byte, 16)

	cipherName := strings.Repeat("Z", 100)
	if len(cipherName) <= n.longNameMax {
		t.Fatalf("setup: cipherName is %d bytes, must be over longNameMax=%d",
			len(cipherName), n.longNameMax)
	}
	hashedName := n.HashLongName(cipherName)

	dir, dirfd := openTempDirfd(t)
	if err := os.WriteFile(filepath.Join(dir, hashedName), nil, 0600); err != nil {
		t.Fatal(err)
	}

	badName := cipherName + BadnameSuffix
	if len(badName) > NameMax {
		t.Fatalf("setup: badName is %d bytes, over NameMax=%d", len(badName), NameMax)
	}
	got, err := n.EncryptAndHashBadName(badName, iv, dirfd)
	if err != nil {
		t.Fatalf("EncryptAndHashBadName(%d-byte badname): %v", len(badName), err)
	}
	if got != hashedName {
		t.Errorf("got %q, want %q", got, hashedName)
	}
}
