package rustio

import (
	"errors"
	"io/fs"
	"strings"
	"syscall"
)

// maxWindowsLinkHops 是解析 Windows 符号链接和目录联接时最多跟随的次数，超过报 ELOOP，同 realpath 的上限。
const maxWindowsLinkHops = 40

// ErrRefusedLink 表示链接的目标离开了本机的盘符命名空间（UNC、设备、NT 路径或盘符相对路径）。
var ErrRefusedLink = errors.New("链接指向 UNC、设备或 NT 路径，已拒绝访问")

// ErrNotDrivePath 表示路径不是本机盘符的绝对路径。
var ErrNotDrivePath = errors.New("只能解析本机盘符的绝对路径")

// WindowsWalkOps 提供逐分量解析 Windows 路径所需的文件系统原语。
// IsLinkLike 为 nil 时只识别 fs.ModeSymlink；Windows 运行时传入同时识别重解析点（含目录联接）的实现。
type WindowsWalkOps struct {
	Lstat      func(string) (fs.FileInfo, error)
	Readlink   func(string) (string, error)
	IsLinkLike func(fs.FileInfo) bool
}

// ResolveWindowsInputPath 把任意 Windows 输入路径转成本机盘符绝对路径（不带 \\?\ 前缀），
// 不做词法 Clean（保留 "link\.." 以便后续逐分量检查链接），且在任何文件系统访问之前拒绝
// UNC、设备、NT 路径、非盘符 verbatim 路径与盘符相对路径。映射网络盘符（如 Z:\）按盘符路径放行。
func ResolveWindowsInputPath(p string, getwd func() (string, error)) (string, error) {
	if strings.IndexByte(p, 0) >= 0 {
		return "", ErrNul
	}
	if p == "" {
		return "", &fs.PathError{Op: "canonicalize", Path: p, Err: syscall.ENOENT}
	}
	if hasVerbatimPrefix(p) {
		plain := StripVerbatimPrefix(p)
		if !IsWindowsDriveAbs(plain) {
			return "", &fs.PathError{Op: "canonicalize", Path: p, Err: ErrNotDrivePath}
		}
		return plain, nil
	}
	if hasTwoSeparators(p) || hasNTPrefix(p) || isWindowsDriveRelative(p) {
		return "", &fs.PathError{Op: "canonicalize", Path: p, Err: ErrNotDrivePath}
	}
	if IsWindowsDriveAbs(p) {
		return p, nil
	}
	if getwd == nil {
		return "", &fs.PathError{Op: "canonicalize", Path: p, Err: ErrNotDrivePath}
	}
	wd, err := getwd()
	if err != nil {
		return "", err
	}
	plainWD := StripVerbatimPrefix(wd)
	if !IsWindowsDriveAbs(plainWD) {
		return "", &fs.PathError{Op: "canonicalize", Path: p, Err: ErrNotDrivePath}
	}
	if isPathSep(p[0]) {
		return plainWD[:2] + p, nil
	}
	return joinWindowsDrivePath(plainWD, p), nil
}

// ResolveWindowsDrivePathWith 完成 Windows 路径的完整解析流程：先校验输入并解析相对路径，
// 再逐分量 Lstat/Readlink（在访问前拒绝指向 UNC/设备/NT/盘符相对目标的链接），最后按需规范化磁盘名。
// 该函数不依赖宿主机 OS，便于在 Linux/macOS/Windows 上用内存文件系统做跨平台回归测试。
func ResolveWindowsDrivePathWith(p string, getwd func() (string, error), ops WindowsWalkOps, onDisk func(string) (string, error)) (string, error) {
	abs, err := ResolveWindowsInputPath(p, getwd)
	if err != nil {
		return "", err
	}
	resolved, err := WalkWindowsLinksWith(abs, ops)
	if err != nil {
		return "", err
	}
	if onDisk == nil {
		return resolved, nil
	}
	return onDisk(resolved)
}

// WalkWindowsLinksWith 逐分量解析 Windows 盘符绝对路径里的符号链接和目录联接，返回不含链接的盘符路径。
func WalkWindowsLinksWith(p string, ops WindowsWalkOps) (string, error) {
	dest, _, err := WalkWindowsWith(p, ops, false)
	return dest, err
}

// WalkWindowsExistingWith 与 WalkWindowsLinksWith 相同，但遇到不存在的分量就停下：返回已解析的
// 盘符前缀（不含链接）和剩下的分量。不存在的分量之后若有 ".." 把解析带回已存在的父目录，会继续检查后续分量。
func WalkWindowsExistingWith(p string, ops WindowsWalkOps) (string, []string, error) {
	return WalkWindowsWith(p, ops, true)
}

// WalkWindowsWith 是 WalkWindowsLinksWith 与 WalkWindowsExistingWith 的共同实现；tolerant 为真时，
// 不存在的分量不是错误。遇到符号链接或重解析点时只读目标，若目标离开盘符命名空间（UNC、设备、NT 路径或盘符相对路径）
// 则立即返回 ErrRefusedLink，从不访问目标。
func WalkWindowsWith(p string, ops WindowsWalkOps, tolerant bool) (string, []string, error) {
	if !IsWindowsDriveAbs(p) {
		return "", nil, ErrNotDrivePath
	}
	isLink := ops.IsLinkLike
	if isLink == nil {
		isLink = func(fi fs.FileInfo) bool { return fi.Mode()&fs.ModeSymlink != 0 }
	}
	vol := normalizeWindowsDriveVol(p[:2])
	dest := vol + `\`
	restStr := p[2:]
	pending := windowsPathParts(restStr)
	trailingSep := len(pending) > 0 && hasTrailingPathSep(restStr)
	rootVerified := false
	links := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case ".":
			continue
		case "..":
			dest = windowsDriveDir(dest)
			continue
		}
		next := joinWindowsDrivePath(dest, name)
		fi, err := ops.Lstat(next)
		if err != nil {
			if tolerant && errors.Is(err, fs.ErrNotExist) {
				rest, back := afterMissing(pending)
				if !back {
					return dest, append([]string{name}, pending...), nil
				}
				// ".." 把解析带回 dest：不存在的分量被抵消，之后的分量照常检查，其中可能有指向网络位置的链接。
				pending = rest
				continue
			}
			return "", nil, err
		}
		rootVerified = true
		if isLink(fi) {
			raw, err := ops.Readlink(next)
			switch {
			case err == nil:
				links++
				if links > maxWindowsLinkHops {
					return "", nil, &fs.PathError{Op: "readlink", Path: next, Err: syscall.ELOOP}
				}
				if raw == "" {
					return "", nil, &fs.PathError{Op: "readlink", Path: next, Err: syscall.ENOENT}
				}
				if RefusedWindowsLinkTarget(raw) {
					return "", nil, &fs.PathError{Op: "readlink", Path: next, Err: ErrRefusedLink}
				}
				if len(pending) == 0 && hasTrailingPathSep(raw) {
					trailingSep = true
				}
				target := normalizeWindowsSeps(StripVerbatimPrefix(raw))
				if tvol := windowsDriveVolume(target); tvol != "" {
					newVol := normalizeWindowsDriveVol(tvol)
					if newVol != windowsDriveVolume(dest) {
						rootVerified = false
					}
					dest = newVol + `\`
					target = target[len(tvol):]
				} else if strings.HasPrefix(target, `\`) {
					dest = windowsDriveVolume(dest) + `\`
				}
				// 相对目标从 dest 继续，dest 是存放这个链接的目录。
				pending = append(windowsPathParts(target), pending...)
				continue
			case !errors.Is(err, syscall.ENOENT):
				return "", nil, err
			}
			// ENOENT：不是链接的重解析点（比如云占位符）按普通条目处理。os.Readlink 只读符号链接和联接，对其他重解析点
			// 返回 ENOENT（Go 1.24 与 1.27 都是如此）。升级 Go 后要复核这一分支；project 包的
			// TestGoVersionIsReviewedForReadlinkENOENT 会在版本未复核时失败。
		}
		if (len(pending) > 0 || trailingSep) && !fi.IsDir() {
			return "", nil, &fs.PathError{Op: "lstat", Path: next, Err: syscall.ENOTDIR}
		}
		dest = next
	}
	if !tolerant && !rootVerified {
		if _, err := ops.Lstat(dest); err != nil {
			return "", nil, err
		}
	}
	return dest, nil, nil
}

// AppendWindowsLexical 把剩下的分量按词法接到盘符路径 base 后面："." 去掉，".." 退一级。
func AppendWindowsLexical(base string, parts []string) string {
	for _, part := range parts {
		switch part {
		case ".":
		case "..":
			base = windowsDriveDir(base)
		default:
			base = joinWindowsDrivePath(base, part)
		}
	}
	return base
}

// RefusedWindowsLinkTarget 报告链接目标是否落在盘符命名空间之外，或其含义取决于链接之外的状态：UNC（\\server\share、
// //server/share）、设备（\\.\）、NT 对象（\??\、/??/）、除本机盘符之外的 verbatim 形式（\\?\UNC\、\\?\Volume{...}\），
// 以及盘符相对路径（C:foo、C:）。盘符相对路径相对于该盘符的当前目录，那是进程的状态而不是链接的状态，walker 无法复现，
// 所以拒绝，不猜测基准目录。映射网络盘符（如 Z:\dir）属于盘符路径，保持放行。
func RefusedWindowsLinkTarget(raw string) bool {
	switch {
	case hasVerbatimPrefix(raw):
		return !IsWindowsDriveAbs(StripVerbatimPrefix(raw))
	case hasTwoSeparators(raw):
		return true
	case hasNTPrefix(raw):
		return true
	case isWindowsDriveRelative(raw):
		return true
	}
	return false
}

// IsWindowsDriveAbs 报告路径以 X:\ 或 X:/ 开头，即盘符的绝对路径。
func IsWindowsDriveAbs(p string) bool {
	return len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && isPathSep(p[2])
}

// afterMissing 处理紧跟在一个不存在的分量之后的分量。那个分量之下什么都不存在，只有 ".." 能把解析带回它的父目录，而父目录
// 是已存在的。back 为真时，rest 是第一个把解析带回父目录的 ".." 之后的分量，调用方从父目录继续检查它们，其中可能有链接；
// 为假时，pending 全都落在不存在的子树里，调用方按词法接上即可，词法结果不会越过父目录。
func afterMissing(pending []string) (rest []string, back bool) {
	depth := 1 // 解析所在的、不存在的子树相对父目录的深度
	for i, part := range pending {
		switch part {
		case ".":
		case "..":
			depth--
			if depth == 0 {
				return pending[i+1:], true
			}
		default:
			depth++
		}
	}
	return nil, false
}

func windowsDriveVolume(p string) string {
	if len(p) >= 2 && isASCIILetter(p[0]) && p[1] == ':' {
		return p[:2]
	}
	return ""
}

func normalizeWindowsDriveVol(vol string) string {
	if len(vol) == 2 && 'a' <= vol[0] && vol[0] <= 'z' && vol[1] == ':' {
		return string([]byte{vol[0] - ('a' - 'A'), ':'})
	}
	return vol
}

func isWindowsDriveRelative(p string) bool {
	return windowsDriveVolume(p) != "" && !IsWindowsDriveAbs(p)
}

func hasVerbatimPrefix(p string) bool {
	return len(p) >= 4 && isPathSep(p[0]) && isPathSep(p[1]) && p[2] == '?' && isPathSep(p[3])
}

func hasNTPrefix(p string) bool {
	return len(p) >= 4 && isPathSep(p[0]) && p[1] == '?' && p[2] == '?' && isPathSep(p[3])
}

func hasTwoSeparators(p string) bool {
	return len(p) >= 2 && isPathSep(p[0]) && isPathSep(p[1])
}

func hasTrailingPathSep(p string) bool {
	return len(p) > 0 && isPathSep(p[len(p)-1])
}

func isASCIILetter(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func normalizeWindowsSeps(p string) string { return strings.ReplaceAll(p, "/", `\`) }

func windowsPathParts(rest string) []string {
	var out []string
	for _, part := range strings.Split(normalizeWindowsSeps(rest), `\`) {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func joinWindowsDrivePath(dir, name string) string {
	if strings.HasSuffix(dir, `\`) || strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + `\` + name
}

func windowsDriveDir(dest string) string {
	if len(dest) <= 3 {
		return dest
	}
	i := strings.LastIndexByte(dest, '\\')
	if i <= 2 {
		return dest[:3]
	}
	return dest[:i]
}
