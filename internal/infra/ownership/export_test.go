// SPDX-License-Identifier: Apache-2.0
package ownership

import "context"

// Pragmas reports the connection's synchronous level and journal mode.
func (s *Store) Pragmas(ctx context.Context) (synchronous int, journal string, err error) {
	if err = s.db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous); err != nil {
		return 0, "", err
	}
	err = s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journal)
	return synchronous, journal, err
}
