package rustio_test

import (
	"errors"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xsec-labs/xsec-plugin-attack-path/sidecar/internal/rustio"
)

type fakeWinFileInfo struct {
	name     string
	mode     fs.FileMode
	junction bool
}

func (i fakeWinFileInfo) Name() string       { return i.name }
func (i fakeWinFileInfo) Size() int64        { return 0 }
func (i fakeWinFileInfo) Mode() fs.FileMode  { return i.mode }
func (i fakeWinFileInfo) ModTime() time.Time { return time.Time{} }
func (i fakeWinFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeWinFileInfo) Sys() any           { return nil }

type fakeWinEntry struct {
	mode     fs.FileMode
	junction bool
	target   string
	readErr  error
}

type fakeWinFS struct {
	entries    map[string]fakeWinEntry
	lstatCalls []string
}

func newFakeWinFS(entries map[string]fakeWinEntry) *fakeWinFS {
	m := make(map[string]fakeWinEntry, len(entries))
	for k, v := range entries {
		m[strings.ToLower(k)] = v
	}
	return &fakeWinFS{entries: m}
}

func (f *fakeWinFS) ops() rustio.WindowsWalkOps {
	return rustio.WindowsWalkOps{
		Lstat:    f.lstat,
		Readlink: f.readlink,
		IsLinkLike: func(fi fs.FileInfo) bool {
			if fi.Mode()&fs.ModeSymlink != 0 {
				return true
			}
			if w, ok := fi.(fakeWinFileInfo); ok && w.junction {
				return true
			}
			return false
		},
	}
}

func (f *fakeWinFS) lstat(name string) (fs.FileInfo, error) {
	f.lstatCalls = append(f.lstatCalls, name)
	e, ok := f.entries[strings.ToLower(name)]
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	base := name
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		base = name[i+1:]
	}
	return fakeWinFileInfo{name: base, mode: e.mode, junction: e.junction}, nil
}

func (f *fakeWinFS) readlink(name string) (string, error) {
	e, ok := f.entries[strings.ToLower(name)]
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrNotExist}
	}
	if e.readErr != nil {
		return "", e.readErr
	}
	if e.target != "" {
		return e.target, nil
	}
	return "", fs.ErrInvalid
}

func TestRefusedWindowsLinkTarget(t *testing.T) {
	for _, p := range []string{
		`\\server\share\x`,
		`//server/share`,
		`\\?\UNC\server\share\x`,
		`//?/unc/server/share`,
		`\??\UNC\server\share\x`,
		`/??/UNC/server/share`,
		`\??/UNC/server/share`,
		`/??\UNC\server\share`,
		`\\.\C:`,
		`\\.\pipe\xsec`,
		`\??\C:\x`,
		`\??/C:/x`,
		`/??\C:\x`,
		`\\?\Volume{1234}\x`,
		`\\?\GLOBALROOT\Device\x`,
		`C:x`,
		`C:..\other`,
		`C:`,
		`\\?\C:foo`,
	} {
		if !rustio.RefusedWindowsLinkTarget(p) {
			t.Errorf("RefusedWindowsLinkTarget(%q) = false, want true", p)
		}
	}
	for _, p := range []string{
		`C:\x`,
		`C:/x`,
		`\\?\C:\x`,
		`Z:\mapped\dir`,
		`z:/mapped/dir`,
		`\\?\Z:\mapped\dir`,
		`\rooted`,
		`relative\x`,
		`..\sibling`,
	} {
		if rustio.RefusedWindowsLinkTarget(p) {
			t.Errorf("RefusedWindowsLinkTarget(%q) = true, want false (local or mapped drive target)", p)
		}
	}
}

func TestResolveWindowsInputPathRefusesNonDriveBeforeGetwd(t *testing.T) {
	getwdCalled := false
	getwd := func() (string, error) {
		getwdCalled = true
		return `C:\work`, nil
	}
	for _, p := range []string{
		`\\server\share\x`,
		`//server/share/x`,
		`\\?\UNC\server\share\x`,
		`//?/unc/server/share/x`,
		`\\.\C:`,
		`\??\C:\x`,
		`/??/C:/x`,
		`\??/C:/x`,
		`/??\C:\x`,
		`\\?\Volume{0123}\x`,
		`\\?\GLOBALROOT\Device\x`,
		`\\?\C:rel`,
		`C:rel`,
		`C:`,
	} {
		getwdCalled = false
		if got, err := rustio.ResolveWindowsInputPath(p, getwd); !errors.Is(err, rustio.ErrNotDrivePath) {
			t.Errorf("ResolveWindowsInputPath(%q) = (%q, %v), want ErrNotDrivePath", p, got, err)
		}
		if getwdCalled {
			t.Errorf("ResolveWindowsInputPath(%q) unexpectedly called getwd", p)
		}
	}

	// Relative path under a UNC working directory must be refused before any access.
	uncWD := func() (string, error) { return `\\server\share`, nil }
	if got, err := rustio.ResolveWindowsInputPath(`a\b`, uncWD); !errors.Is(err, rustio.ErrNotDrivePath) {
		t.Fatalf("relative under UNC cwd: got (%q, %v), want ErrNotDrivePath", got, err)
	}

	// Relative path preserves link\.. without lexical Clean so the walker inspects link.
	got, err := rustio.ResolveWindowsInputPath(`link\..\ok.txt`, getwd)
	if err != nil || got != `C:\work\link\..\ok.txt` {
		t.Fatalf("relative path = (%q, %v), want C:\\work\\link\\..\\ok.txt", got, err)
	}

	// Verbatim drive path and mapped drive path are accepted.
	if got, err := rustio.ResolveWindowsInputPath(`\\?\C:\plugin\skills`, getwd); err != nil || got != `C:\plugin\skills` {
		t.Fatalf("verbatim drive path = (%q, %v)", got, err)
	}
	if got, err := rustio.ResolveWindowsInputPath(`Z:\mapped\plugin`, getwd); err != nil || got != `Z:\mapped\plugin` {
		t.Fatalf("mapped drive path = (%q, %v)", got, err)
	}
}

func TestWalkWindowsLinksRefusesUNCSymlinksAndJunctionsBeforeAccess(t *testing.T) {
	targets := []string{
		`\\evil\share\x`,
		`//evil/share/x`,
		`\\?\UNC\evil\share\x`,
		`//?/unc/evil/share/x`,
		`\??\UNC\evil\share\x`,
		`\\.\C:`,
		`\??\C:\x`,
		`\\?\Volume{deadbeef}\x`,
		`C:..\other`,
	}
	kinds := []struct {
		name  string
		entry func(target string) fakeWinEntry
	}{
		{
			name:  "symlink",
			entry: func(target string) fakeWinEntry { return fakeWinEntry{mode: fs.ModeSymlink, target: target} },
		},
		{
			name: "junction",
			// On Windows Go 1.23+, os.Lstat reports a directory junction with ModeIrregular (not ModeSymlink)
			// plus FILE_ATTRIBUTE_REPARSE_POINT.
			entry: func(target string) fakeWinEntry {
				return fakeWinEntry{mode: fs.ModeIrregular, junction: true, target: target}
			},
		},
	}

	for _, kind := range kinds {
		for _, target := range targets {
			for _, tc := range []struct {
				name      string
				input     string
				wantCalls string
			}{
				{
					name:      "intermediate",
					input:     `C:\plugin\link\skills\ok\SKILL.md`,
					wantCalls: `C:\plugin|C:\plugin\link`,
				},
				{
					name:      "terminal",
					input:     `C:\plugin\link`,
					wantCalls: `C:\plugin|C:\plugin\link`,
				},
				{
					name:      "cancelled_by_parent_dotdot",
					input:     `C:\plugin\link\..\ok.txt`,
					wantCalls: `C:\plugin|C:\plugin\link`,
				},
			} {
				fsys := newFakeWinFS(map[string]fakeWinEntry{
					`C:\plugin`:        {mode: fs.ModeDir},
					`C:\plugin\link`:   kind.entry(target),
					`C:\plugin\ok.txt`: {mode: 0},
				})
				got, err := rustio.ResolveWindowsDrivePathWith(tc.input, nil, fsys.ops(), nil)
				if !errors.Is(err, rustio.ErrRefusedLink) {
					t.Errorf("%s/%s target=%q: got (%q, %v), want ErrRefusedLink", kind.name, tc.name, target, got, err)
				}
				if calls := strings.Join(fsys.lstatCalls, "|"); calls != tc.wantCalls {
					t.Errorf("%s/%s target=%q: Lstat calls = %q, want %q", kind.name, tc.name, target, calls, tc.wantCalls)
				}
			}
		}
	}
}

func TestWalkWindowsLinksChainedLinkToUNCAndMappedDriveAllowed(t *testing.T) {
	// Chained local link -> UNC link must still refuse before touching UNC.
	fsys := newFakeWinFS(map[string]fakeWinEntry{
		`C:\plugin`:      {mode: fs.ModeDir},
		`C:\plugin\hop1`: {mode: fs.ModeIrregular, junction: true, target: `C:\plugin\hop2`},
		`C:\plugin\hop2`: {mode: fs.ModeSymlink, target: `\\evil\share\secret`},
	})
	if got, err := rustio.WalkWindowsLinksWith(`C:\plugin\hop1\SKILL.md`, fsys.ops()); !errors.Is(err, rustio.ErrRefusedLink) {
		t.Fatalf("chained UNC link = (%q, %v), want ErrRefusedLink", got, err)
	}
	if calls := strings.Join(fsys.lstatCalls, "|"); calls != `C:\plugin|C:\plugin\hop1|C:\plugin|C:\plugin\hop2` {
		t.Fatalf("chained UNC Lstat calls = %q", calls)
	}

	// Mapped network drive (Z:\) stays allowed per #622 item 3.
	mappedFS := newFakeWinFS(map[string]fakeWinEntry{
		`C:\plugin`:          {mode: fs.ModeDir},
		`C:\plugin\mapped`:   {mode: fs.ModeIrregular, junction: true, target: `z:\trusted`},
		`Z:\trusted`:         {mode: fs.ModeDir},
		`Z:\trusted\file.md`: {mode: 0},
	})
	got, err := rustio.WalkWindowsLinksWith(`c:\plugin\mapped\file.md`, mappedFS.ops())
	if err != nil {
		t.Fatalf("mapped drive target refused: %v", err)
	}
	if got != `Z:\trusted\file.md` {
		t.Fatalf("mapped drive resolved = %q, want Z:\\trusted\\file.md", got)
	}
}

func TestWalkWindowsLinksNonLinkReparseTrailingSepAndLoop(t *testing.T) {
	// Non-link reparse point (os.Readlink returns ENOENT) is traversed normally.
	fsys := newFakeWinFS(map[string]fakeWinEntry{
		`C:\cloud`:          {mode: fs.ModeDir, junction: true, readErr: syscall.ENOENT},
		`C:\cloud\file.txt`: {mode: 0},
		`C:\loopA`:          {mode: fs.ModeSymlink, target: `C:\loopB`},
		`C:\loopB`:          {mode: fs.ModeSymlink, target: `C:\loopA`},
	})
	if got, err := rustio.WalkWindowsLinksWith(`C:\cloud\file.txt`, fsys.ops()); err != nil || got != `C:\cloud\file.txt` {
		t.Fatalf("cloud placeholder = (%q, %v), want C:\\cloud\\file.txt", got, err)
	}
	if _, err := rustio.WalkWindowsLinksWith(`C:\cloud\file.txt\`, fsys.ops()); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("trailing sep on regular file: err = %v, want ENOTDIR", err)
	}
	if _, err := rustio.WalkWindowsLinksWith(`C:\loopA`, fsys.ops()); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("symlink loop: err = %v, want ELOOP", err)
	}
}

func TestWalkWindowsExistingRefusesUNCLinkAfterCancelledMissing(t *testing.T) {
	fsys := newFakeWinFS(map[string]fakeWinEntry{
		`C:\xsec`:      {mode: fs.ModeDir},
		`C:\xsec\link`: {mode: fs.ModeSymlink, target: `\\evil\share\x`},
	})
	if _, _, err := rustio.WalkWindowsExistingWith(`C:\xsec\missing\..\link\inner.txt`, fsys.ops()); !errors.Is(err, rustio.ErrRefusedLink) {
		t.Fatalf("err = %v, want ErrRefusedLink", err)
	}
	if calls := strings.Join(fsys.lstatCalls, "|"); calls != `C:\xsec|C:\xsec\missing|C:\xsec\link` {
		t.Fatalf("Lstat calls = %q", calls)
	}
}

func TestWalkWindowsLinksStrictVerifiesDriveRootExistence(t *testing.T) {
	// Missing drive Q:\ must fail even when navigated via "." or ".." or via a link on C:\.
	for _, tc := range []struct {
		name      string
		input     string
		wantCalls string
	}{
		{name: "bare_missing_drive", input: `Q:\`, wantCalls: `Q:\`},
		{name: "dot_on_missing_drive", input: `Q:\.`, wantCalls: `Q:\`},
		{name: "dotdot_on_missing_drive", input: `Q:\..`, wantCalls: `Q:\`},
		{name: "link_to_missing_drive_root", input: `C:\dir\toQ`, wantCalls: `C:\dir|C:\dir\toQ|Q:\`},
		{name: "link_to_missing_drive_dot", input: `C:\dir\toQDot`, wantCalls: `C:\dir|C:\dir\toQDot|Q:\`},
		{name: "link_to_missing_drive_dotdot", input: `C:\dir\toQDotDot`, wantCalls: `C:\dir|C:\dir\toQDotDot|Q:\`},
	} {
		fsys := newFakeWinFS(map[string]fakeWinEntry{
			`C:\dir`:           {mode: fs.ModeDir},
			`C:\dir\toQ`:       {mode: fs.ModeSymlink, target: `Q:\`},
			`C:\dir\toQDot`:    {mode: fs.ModeSymlink, target: `Q:\.`},
			`C:\dir\toQDotDot`: {mode: fs.ModeSymlink, target: `Q:\..`},
		})
		if got, err := rustio.WalkWindowsLinksWith(tc.input, fsys.ops()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s (%q): got (%q, %v), want ErrNotExist", tc.name, tc.input, got, err)
		}
		if calls := strings.Join(fsys.lstatCalls, "|"); calls != tc.wantCalls {
			t.Errorf("%s (%q): Lstat calls = %q, want %q", tc.name, tc.input, calls, tc.wantCalls)
		}
	}

	// Link to an existing drive root (Z:\) succeeds after verifying Z:\ exists.
	fsys := newFakeWinFS(map[string]fakeWinEntry{
		`C:\dir`:     {mode: fs.ModeDir},
		`C:\dir\toZ`: {mode: fs.ModeIrregular, junction: true, target: `Z:\`},
		`Z:\`:        {mode: fs.ModeDir},
	})
	got, err := rustio.WalkWindowsLinksWith(`C:\dir\toZ`, fsys.ops())
	if err != nil || got != `Z:\` {
		t.Fatalf("link to existing Z:\\ = (%q, %v), want Z:\\", got, err)
	}
	if calls := strings.Join(fsys.lstatCalls, "|"); calls != `C:\dir|C:\dir\toZ|Z:\` {
		t.Fatalf("link to existing Z:\\ Lstat calls = %q", calls)
	}
}
