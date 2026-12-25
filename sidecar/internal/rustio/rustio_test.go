package rustio_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/rustio"
)

// TestStripVerbatimPrefix 覆盖 canonicalize 输出和普通路径的形式：两种分隔符都认，UNC 不分大小写，其余路径不变。
func TestStripVerbatimPrefix(t *testing.T) {
	cases := map[string]string{
		`\\?\C:\plugins\rt\1.0.0`:    `C:\plugins\rt\1.0.0`,
		`\\?\UNC\host\share\plugins`: `\\host\share\plugins`,
		`\\?\unc\srv\share`:          `\\srv\share`,
		`\\?\Unc/srv/share`:          `\\srv/share`,
		`//?/C:/x`:                   `C:/x`,
		`\\?\`:                       ``,
		`C:\plain`:                   `C:\plain`,
		`\\srv\share`:                `\\srv\share`,
		`\\.\PhysicalDrive0`:         `\\.\PhysicalDrive0`,
		`\??\C:\x`:                   `\??\C:\x`,
		`/srv/plugins/rt`:            `/srv/plugins/rt`,
		``:                           ``,
	}
	for in, want := range cases {
		if got := rustio.StripVerbatimPrefix(in); got != want {
			t.Errorf("StripVerbatimPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestErrorText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("errno 文本取 glibc 的")
	}
	tests := []struct {
		err  error
		want string
	}{
		{syscall.ENOENT, "No such file or directory (os error 2)"},
		{&fs.PathError{Op: "open", Path: "/x", Err: syscall.EACCES}, "Permission denied (os error 13)"},
		{&fs.PathError{Op: "open", Path: "/x", Err: syscall.EISDIR}, "Is a directory (os error 21)"},
		{&fs.PathError{Op: "x", Path: "/x", Err: syscall.ENOTDIR}, "Not a directory (os error 20)"},
		{rustio.ErrNul, "file name contained an unexpected NUL byte"},
		{errors.New("plain"), "plain"},
	}
	for _, tc := range tests {
		if got := rustio.ErrorText(tc.err); got != tc.want {
			t.Errorf("ErrorText(%v)=%q, want %q", tc.err, got, tc.want)
		}
	}
	// ELOOP 的数值随系统变，文本相同
	got := rustio.ErrorText(syscall.ELOOP)
	if !strings.HasPrefix(got, "Too many levels of symbolic links (os error ") {
		t.Errorf("ELOOP=%q", got)
	}
}

func TestCanonicalize(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("符号链接需要权限")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	loopA, loopB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)

	if got, err := rustio.Canonicalize(link); err != nil || got != file {
		t.Errorf("link -> %q,%v", got, err)
	}
	if got, err := rustio.Canonicalize(dir + "/x/../f.txt"); err == nil {
		t.Errorf("x 不存在，.. 不能越过它: %q", got)
	}
	if got, err := rustio.Canonicalize(dir + "/./f.txt"); err != nil || got != file {
		t.Errorf("dot -> %q,%v", got, err)
	}
	if got, err := rustio.Canonicalize(dir + "/sub/../f.txt"); err == nil {
		t.Errorf("sub 不存在: %q", got)
	}
	if _, err := rustio.Canonicalize(file + "/"); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("文件加斜杠: %v", err)
	}
	if _, err := rustio.Canonicalize(file + "/child"); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("文件下的子项: %v", err)
	}
	if got, err := rustio.Canonicalize(dir + "//./f.txt"); err != nil || got != file {
		t.Errorf("重复斜杠: %q,%v", got, err)
	}
	if _, err := rustio.Canonicalize(filepath.Join(dir, "missing")); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("missing: %v", err)
	}
	if _, err := rustio.Canonicalize(""); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("empty: %v", err)
	}
	if _, err := rustio.Canonicalize("a\x00b"); !errors.Is(err, rustio.ErrNul) {
		t.Errorf("NUL: %v", err)
	}
	if _, err := rustio.Canonicalize(loopA); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("loop: %v", err)
	}
}

func TestStartsWith(t *testing.T) {
	sep := string(filepath.Separator)
	p := func(parts ...string) string {
		if runtime.GOOS == "windows" {
			return `C:\` + strings.Join(parts, sep)
		}
		return sep + strings.Join(parts, sep)
	}
	tests := []struct {
		path, root string
		want       bool
	}{
		{p("a", "b", "c"), p("a", "b"), true},
		{p("a", "b"), p("a", "b"), true},
		{p("a", "bc"), p("a", "b"), false}, // 不是字符串前缀
		{p("a"), p("a", "b"), false},
		{p("a", "b", "..", "c"), p("a", "b"), false}, // Clean 之后是 a/c
		{p("a", "b") + sep, p("a", "b"), true},
		{p("x", "b"), p("a", "b"), false},
	}
	for _, tc := range tests {
		if got := rustio.StartsWith(tc.path, tc.root); got != tc.want {
			t.Errorf("StartsWith(%q,%q)=%v, want %v", tc.path, tc.root, got, tc.want)
		}
	}
}
