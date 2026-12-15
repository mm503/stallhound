//go:build !linux && !darwin

package probe

func defaultInterface() string { return "" }
func linkKind(string) string   { return "" }
