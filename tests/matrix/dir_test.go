package matrix

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/rfjakob/gocryptfs/v2/tests/test_helpers"
)

// Test Mkdir and Rmdir
func TestMkdirRmdir(t *testing.T) {
	test_helpers.TestMkdirRmdir(t, test_helpers.DefaultPlainDir)
}

// Overwrite an empty directory with another directory
func TestDirOverwrite(t *testing.T) {
	dir1 := test_helpers.DefaultPlainDir + "/DirOverwrite1"
	dir2 := test_helpers.DefaultPlainDir + "/DirOverwrite2"
	err := os.Mkdir(dir1, 0777)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Mkdir(dir2, 0777)
	if err != nil {
		t.Fatal(err)
	}
	err = syscall.Rename(dir1, dir2)
	if err != nil {
		t.Fatal(err)
	}
}

// Overwrite an empty directory that has a long name with another directory.
// The .name file of the target used to get lost, hiding the directory.
// https://github.com/rfjakob/gocryptfs/issues/1069
func TestDirOverwriteLongName(t *testing.T) {
	parent := test_helpers.DefaultPlainDir + "/" + t.Name()
	src := parent + "/src"
	dst := parent + "/" + strings.Repeat("z", 255)
	for _, dir := range []string{parent, src, dst} {
		err := os.Mkdir(dir, 0777)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := os.WriteFile(src+"/file", nil, 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = syscall.Rename(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if !test_helpers.VerifyExistence(t, dst) {
		t.Error("dst is not in directory listing")
	}
	if !test_helpers.VerifyExistence(t, dst+"/file") {
		t.Error("dst/file is not in directory listing")
	}
}

// Test that we can create and remove a directory regardless of the permission it has
// https://github.com/rfjakob/gocryptfs/issues/354
func TestRmdirPerms(t *testing.T) {
	for _, perm := range []uint32{0000, 0100, 0200, 0300, 0400, 0500, 0600, 0700} {
		dir := fmt.Sprintf("TestRmdir%#o", perm)
		path := test_helpers.DefaultPlainDir + "/" + dir
		err := syscall.Mkdir(path, perm)
		if err != nil {
			t.Fatalf("Mkdir %q: %v", dir, err)
		}
		err = syscall.Rmdir(path)
		if err != nil {
			t.Fatalf("Rmdir %q: %v", dir, err)
		}
	}
}

// TestHaveDotdot checks that we have "." and ".." in a directory.
// (gocryptfs v2.0-beta1 did not!)
func TestHaveDotdot(t *testing.T) {
	dir1 := test_helpers.DefaultPlainDir + "/TestHaveDotdot"
	err := os.Mkdir(dir1, 0700)
	if err != nil {
		t.Fatal(err)
	}
	// All Go readdir functions filter out "." and "..".
	// Fall back to "ls -a" which does not.
	out, err := exec.Command("ls", "-a", dir1).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	have := string(out)
	want := ".\n..\n"
	if have != want {
		t.Errorf("have=%q want=%q", have, want)
	}
}

// mkdir used to report the wrong file mode when creating a read-only
// director.
// https://github.com/rfjakob/gocryptfs/issues/964
func Test555Dir(t *testing.T) {
	dir1 := test_helpers.DefaultPlainDir + "/" + t.Name()
	err := os.Mkdir(dir1, 0555)
	if err != nil {
		t.Fatal(err)
	}

	// Avoid permission errors when cleaning up the directory later
	defer syscall.Chmod(dir1, 0700)

	var st syscall.Stat_t
	err = syscall.Stat(dir1, &st)
	if err != nil {
		t.Fatal(err)
	}
	have := st.Mode & 0777
	if have != 0555 {
		t.Errorf("wrong mode. want 0555 have %04o", have)
	}
}

// mkdir used to drop the inherited setgid bit when creating a read-only
// directory.
// https://github.com/rfjakob/gocryptfs/issues/1063
func TestMkdirSetgid(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("setgid inheritance is only checked on Linux")
	}
	parent := test_helpers.DefaultPlainDir + "/" + t.Name()
	err := os.Mkdir(parent, 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = syscall.Chmod(parent, 02755)
	if err != nil {
		t.Fatal(err)
	}
	dir1 := parent + "/dir1"
	err = os.Mkdir(dir1, 0500)
	if err != nil {
		t.Fatal(err)
	}

	// Avoid permission errors when cleaning up the directory later
	defer syscall.Chmod(dir1, 0700)

	var st syscall.Stat_t
	err = syscall.Stat(dir1, &st)
	if err != nil {
		t.Fatal(err)
	}
	have := st.Mode & 07777
	if have != 02500 {
		t.Errorf("wrong mode. want 02500 have %05o", have)
	}
}
