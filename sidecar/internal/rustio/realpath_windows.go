//go:build windows

package rustio

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// Canonicalize 是 std::fs::canonicalize：路径必须存在，结果是绝对盘符路径（不带 \\?\ 前缀），
// 符号链接与目录联接逐分量展开，并在访问前拒绝 UNC、设备、NT 路径与盘符相对目标。
func Canonicalize(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", ErrNul
	}
	if p == "" {
		return "", &fs.PathError{Op: "realpath", Path: p, Err: syscall.ERROR_PATH_NOT_FOUND}
	}
	return ResolveWindowsDrivePathWith(p, os.Getwd, DefaultWindowsWalkOps(), OnDiskWindowsNames)
}
