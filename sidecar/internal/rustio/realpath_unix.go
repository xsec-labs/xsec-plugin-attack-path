//go:build !windows

package rustio

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// maxSymlinks 是 SYMLOOP_MAX（Linux 内核与 glibc 的 realpath 都是 40）。
const maxSymlinks = 40

// Canonicalize 是 std::fs::canonicalize（libc 的 realpath）：路径必须存在，结果是绝对路径、符号链接全部展开。
//
// 不能用 filepath.EvalSymlinks：它先做词法清理，“不存在的目录/..”会被悄悄抹掉，而 realpath 在不存在的分量上直接失败；
// 它对“文件/”这类末尾斜杠也不报 ENOTDIR。这里逐个分量 lstat，照 realpath 的规则走。
func Canonicalize(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", ErrNul
	}
	if p == "" {
		return "", pathErr(p, syscall.ENOENT)
	}
	var resolved []string // 已经解析好的物理路径分量
	if !strings.HasPrefix(p, "/") {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		resolved = splitPath(wd)
	}
	pending := splitPath(p)
	trailingSlash := strings.HasSuffix(p, "/")
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		current := "/" + strings.Join(append(append([]string{}, resolved...), part), "/")
		info, err := os.Lstat(current)
		if err != nil {
			return "", pathErr(p, errnoOf(err))
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			links++
			if links > maxSymlinks {
				return "", pathErr(p, syscall.ELOOP)
			}
			target, err := os.Readlink(current)
			if err != nil {
				return "", pathErr(p, errnoOf(err))
			}
			if strings.HasPrefix(target, "/") {
				resolved = nil
			}
			if strings.HasSuffix(target, "/") {
				trailingSlash = true
			}
			pending = append(splitPath(target), pending...)
			continue
		}
		if len(pending) > 0 || trailingSlash {
			// 后面还有分量（或末尾有斜杠），这一个必须是目录。
			if !info.IsDir() {
				return "", pathErr(p, syscall.ENOTDIR)
			}
		}
		resolved = append(resolved, part)
	}
	return "/" + strings.Join(resolved, "/"), nil
}

func splitPath(p string) []string {
	var out []string
	for _, part := range strings.Split(p, "/") {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func pathErr(path string, errno syscall.Errno) error {
	return &fs.PathError{Op: "realpath", Path: path, Err: errno}
}

func errnoOf(err error) syscall.Errno {
	var en syscall.Errno
	if errors.As(err, &en) {
		return en
	}
	return syscall.EIO
}
