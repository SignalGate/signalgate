package migrate

// SetBeforeReconcile installs f as the hook Run calls right before the
// retention reconcile (with the migration lock held) and returns the
// function that removes it. Tests only.
func SetBeforeReconcile(f func()) (restore func()) {
	prev := beforeReconcile
	beforeReconcile = f
	return func() { beforeReconcile = prev }
}
