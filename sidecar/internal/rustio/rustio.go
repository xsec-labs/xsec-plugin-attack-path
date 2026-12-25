// Package rustio 复刻 Rust 标准库文件系统调用的行为与错误文本。
//
// 用户会在界面上看到这些文本（例如成果预览的“不可用”原因就是 io::Error 的 Display），所以要和 Rust 逐字相等：
// 操作系统错误的格式是“<strerror 文本> (os error <errno>)”，strerror 取 libc 的首字母大写文本。
package rustio

import (
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

// ErrNul 是路径含 NUL 字节：Rust 的 CString 转换失败，文本固定，没有 errno。
var ErrNul = errors.New("file name contained an unexpected NUL byte")

// strerror 是 glibc 的文本。macOS 对这些常见码的文本相同；其余的码用 Go 的文本首字母大写兜底。
var strerror = map[syscall.Errno]string{
	syscall.EPERM:        "Operation not permitted",
	syscall.ENOENT:       "No such file or directory",
	syscall.EIO:          "Input/output error",
	syscall.EBADF:        "Bad file descriptor",
	syscall.ENOMEM:       "Cannot allocate memory",
	syscall.EACCES:       "Permission denied",
	syscall.EBUSY:        "Device or resource busy",
	syscall.EEXIST:       "File exists",
	syscall.ENOTDIR:      "Not a directory",
	syscall.EISDIR:       "Is a directory",
	syscall.EINVAL:       "Invalid argument",
	syscall.ENFILE:       "Too many open files in system",
	syscall.EMFILE:       "Too many open files",
	syscall.ENOSPC:       "No space left on device",
	syscall.EROFS:        "Read-only file system",
	syscall.ENAMETOOLONG: "File name too long",
	syscall.ELOOP:        "Too many levels of symbolic links",
}

// ErrorText 是 err 在 Rust 里的 Display 文本。不是文件系统错误的原样返回。
func ErrorText(err error) string {
	if errors.Is(err, ErrNul) {
		return ErrNul.Error()
	}
	var en syscall.Errno
	if !errors.As(err, &en) {
		return err.Error()
	}
	text, ok := strerror[en]
	if !ok {
		text = capitalize(en.Error())
	}
	return text + " (os error " + itoa(int(en)) + ")"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func capitalize(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}

// StartsWith 是 xsec_core::path_starts_with：逐个路径分量比较，root 的每个分量都要和 path 的对应分量相等。
// 不是字符串前缀比较（/a/bc 不在 /a/b 之下）；Windows 上分量不分大小写。
func StartsWith(path, root string) bool {
	pc, rc := components(path), components(root)
	if len(rc) > len(pc) {
		return false
	}
	for i := range rc {
		if !componentEqual(pc[i], rc[i]) {
			return false
		}
	}
	return true
}

// StripVerbatimPrefix 去掉 Windows 的 verbatim 前缀：\\?\UNC\ 换成 \\，\\?\ 直接去掉。两种分隔符都认，UNC 不分大小写
// （只折叠 ASCII，同 str::eq_ignore_ascii_case）。其余路径原样返回。canonicalize 的结果带这个前缀，比较或拼接路径前要先去掉，
// 否则 \\?\C:\x 与 C:\x 不相等，设备目录就与普通路径不相交。
func StripVerbatimPrefix(p string) string {
	if len(p) >= 4 && isPathSep(p[0]) && isPathSep(p[1]) && p[2] == '?' && isPathSep(p[3]) {
		rest := p[4:]
		if len(rest) >= 4 && isUNCName(rest[:3]) && isPathSep(rest[3]) {
			return `\\` + rest[4:]
		}
		return rest
	}
	return p
}

func isPathSep(c byte) bool { return c == '\\' || c == '/' }

// isUNCName 报告 s 是否为 UNC，只折叠 ASCII。
func isUNCName(s string) bool {
	return len(s) == 3 && asciiLower(s[0]) == 'u' && asciiLower(s[1]) == 'n' && asciiLower(s[2]) == 'c'
}

func asciiLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func components(p string) []string {
	clean := filepath.Clean(p)
	vol := filepath.VolumeName(clean)
	rest := clean[len(vol):]
	var out []string
	if vol != "" {
		out = append(out, vol)
	}
	if strings.HasPrefix(rest, string(filepath.Separator)) {
		out = append(out, string(filepath.Separator))
	}
	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		if part != "" && part != "." {
			out = append(out, part)
		}
	}
	return out
}
