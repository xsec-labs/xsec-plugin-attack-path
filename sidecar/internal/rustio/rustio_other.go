//go:build !windows

package rustio

func componentEqual(a, b string) bool { return a == b }
