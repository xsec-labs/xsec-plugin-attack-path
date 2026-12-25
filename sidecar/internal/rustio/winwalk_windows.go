//go:build windows

package rustio

import (
	"io/fs"
	"os"
	"syscall"
)

const fileAttributeReparsePoint = 0x0400

// IsWindowsLinkLike 识别 Windows 上的符号链接及所有重解析点（目录联接、云占位符等）。
func IsWindowsLinkLike(fi fs.FileInfo) bool {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return true
	}
	attrs, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && attrs.FileAttributes&fileAttributeReparsePoint != 0
}

// DefaultWindowsWalkOps 返回使用真实操作系统 Lstat/Readlink 与重解析点检测的原语集合。
func DefaultWindowsWalkOps() WindowsWalkOps {
	return WindowsWalkOps{
		Lstat:      os.Lstat,
		Readlink:   os.Readlink,
		IsLinkLike: IsWindowsLinkLike,
	}
}

// ResolveWindowsDrivePath 严格解析本机盘符绝对路径里的符号链接和目录联接，不打开文件，
// 拒绝非盘符输入及指向 UNC、设备、NT 路径或盘符相对路径的链接，并返回磁盘上存储的分量名（不带 \\?\ 前缀）。
func ResolveWindowsDrivePath(p string) (string, error) {
	if !IsWindowsDriveAbs(p) {
		return "", ErrNotDrivePath
	}
	resolved, err := WalkWindowsLinksWith(p, DefaultWindowsWalkOps())
	if err != nil {
		return "", err
	}
	return OnDiskWindowsNames(resolved)
}

// OnDiskWindowsNames 返回每个分量都是磁盘上存储的名字的盘符路径。FindFirstFile 报告存储的名字，
// 由此定下大小写、8.3 短名、末尾的点和空格。
func OnDiskWindowsNames(p string) (string, error) {
	if !IsWindowsDriveAbs(p) {
		return "", ErrNotDrivePath
	}
	vol := normalizeWindowsDriveVol(p[:2])
	out := vol + `\`
	for _, name := range windowsPathParts(p[2:]) {
		stored, err := storedWindowsName(joinWindowsDrivePath(out, name))
		if err != nil {
			return "", err
		}
		out = joinWindowsDrivePath(out, stored)
	}
	return out, nil
}

// windowsLongPathThreshold matches Go's os/path_windows.go fixLongPath limit:
// FindFirstFile rejects paths at or near MAX_PATH (260) unless given a \\?\ prefix.
// Shorter paths stay without \\?\ so Win32 trailing dot/space and 8.3 normalization apply.
const windowsLongPathThreshold = 248

// storedWindowsName 返回 p 所指条目在磁盘上存储的名字。
func storedWindowsName(p string) (string, error) {
	query := p
	if len(query) >= windowsLongPathThreshold {
		query = `\\?\` + query
	}
	ptr, err := syscall.UTF16PtrFromString(query)
	if err != nil {
		return "", err
	}
	var data syscall.Win32finddata
	h, err := syscall.FindFirstFile(ptr, &data)
	if err != nil {
		return "", &fs.PathError{Op: "FindFirstFile", Path: p, Err: err}
	}
	syscall.FindClose(h)
	return syscall.UTF16ToString(data.FileName[:]), nil
}
