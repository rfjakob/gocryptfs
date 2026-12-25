package fsck

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/tests/test_helpers"
)

// TestBrokenLongnames checks a filesystem that contains these files:
//
//	gocryptfs.longname.YEuC...  "long_xxx[...]", correct
//	gocryptfs.longname.AAAA...  copy of the above, so the hash is wrong
//	gocryptfs.longname.6I6I...  "short". The hash is correct, but the name is
//	                            too short to be stored as a long name.
//	gocryptfs.longname.O0uY...  "300_xxx[...]", 300 bytes long. The limit is 255.
//	gocryptfs.longname.5sd0...  "slash_/_xxx[...]", contains a slash
//	gocryptfs.longname.hIDY...  "null_\000_xxx[...]", contains a null byte
//	gocryptfs.longname.47DE...  the .name file is empty
//	gocryptfs.longname.QfIX...  "", encrypted. Like "short", this is too short.
func TestBrokenLongnames(t *testing.T) {
	cmd := exec.Command(test_helpers.GocryptfsBinary, "-fsck", "-extpass", "echo test", "broken_longnames")
	outBin, err := cmd.CombinedOutput()
	out := string(outBin)
	t.Log(out)
	code := test_helpers.ExtractCmdExitCode(err)
	if code != exitcodes.FsckErrors {
		t.Errorf("wrong exit code, have=%d want=%d", code, exitcodes.FsckErrors)
	}
	checkSummary(t, out, 7)
	for _, want := range []string{
		`fsck: corrupt entry in dir "": "gocryptfs.longname.` + strings.Repeat("A", 43) + `"`,
		`fsck: corrupt entry in dir "": "gocryptfs.longname.6I6I2e9pZtANswnjP3q7FYm9xaEfWLTYoA0A3_CdDvA"`,
		`fsck: corrupt entry in dir "": "gocryptfs.longname.O0uY_pvhK3coRwPug30N59M8KosI8ViZyl7wrtTE-P4"`,
		`fsck: corrupt entry in dir "": "gocryptfs.longname.47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"`,
		`fsck: corrupt entry in dir "": "gocryptfs.longname.QfIXS0ukrx56ncLC46I-ZwPBzJhMnUi4N4B3-YUfP5M"`,
		// When decryption fails, the content of the .name file is reported
		// instead of the file name. Slash:
		`fsck: corrupt entry in dir "": "FEmHnl3Y2zKCAFhoPpA2tvOBqOcw8d5S`,
		// Null byte:
		`fsck: corrupt entry in dir "": "mia4naWgUdLbpFXfW-rfQ0bii2dYMvx6`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q not found in output", want)
		}
	}
}

// TestBrokenLongnamesMount mounts the filesystem described at
// TestBrokenLongnames and checks that only the correct file is visible.
func TestBrokenLongnamesMount(t *testing.T) {
	pDir := test_helpers.TmpDir + "/" + t.Name()
	// The corrupt entries cause warnings, so we have to disable -wpanic
	test_helpers.MountOrFatal(t, "broken_longnames", pDir, "-extpass=echo test", "-ro", "-wpanic=false")
	defer test_helpers.UnmountPanic(pDir)

	if !test_helpers.VerifyExistence(t, pDir+"/long_"+strings.Repeat("x", 195)) {
		t.Error("the correct file should exist")
	}
	if test_helpers.VerifyExistence(t, pDir+"/short") {
		t.Error("\"short\" should not exist")
	}
	// VerifyExistence does not notice when a name is listed twice, and we cannot
	// ask for names that contain a slash or a null byte.
	entries, err := os.ReadDir(pDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("want 1 directory entry, have %d: %v", len(entries), entries)
	}
}
