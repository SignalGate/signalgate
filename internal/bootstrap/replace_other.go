//go:build !windows

package bootstrap

// prepareReplace does nothing outside Windows: a rename replaces a file
// whatever its mode.
func prepareReplace(final string) (undo func(), err error) { return func() {}, nil }
