package storage

import "time"

// Position is a keyset position in a list ordered by (created_at, id): the
// sort key of the last item of the previous page. A ListPage call returns
// the items strictly after it. The admin plane carries it to the caller as
// an opaque cursor.
type Position struct {
	CreatedAt time.Time
	ID        string
}
