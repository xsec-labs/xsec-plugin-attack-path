//go:build windows

package rustio

import "strings"

func componentEqual(a, b string) bool { return strings.EqualFold(a, b) }
