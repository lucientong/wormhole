package auth

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func checkSQLiteSettings(t *testing.T, db *sql.DB, mode string) {
	t.Helper()
	require.Equal(t, 1, db.Stats().MaxOpenConnections)
	conn, err := db.Conn(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	var journal string
	var syncMode, timeout int
	require.NoError(t, conn.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&journal))
	require.NoError(t, conn.QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&syncMode))
	require.NoError(t, conn.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout))
	require.Equal(t, mode, journal)
	require.Equal(t, 1, syncMode)
	require.Equal(t, 5000, timeout)
}

func TestSQLiteConnections(t *testing.T) {
	require.Equal(t, "file:///C:/app%20data/a%3Fb%23%25.db", sqliteFileURI("C:/app data/a?b#%.db"))
	_, err := sqliteDSN("unsafe\x00name")
	require.Error(t, err)
	dir := t.TempDir()
	t.Chdir(dir)
	name := "store # %3f % +.db"
	if os.PathSeparator == '/' {
		name += "?mode=memory&_pragma=query_only(1)"
	}
	s, err := NewSQLiteStore(SQLiteStoreConfig{Path: name})
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.SaveRevokedToken("kept", time.Time{}))
	require.FileExists(t, filepath.Join(dir, name))
	a, err := NewSQLiteAuditStore(SQLiteAuditStoreConfig{Path: name})
	require.NoError(t, err)
	defer a.Close()
	for _, db := range []*sql.DB{s.db, a.db} {
		checkSQLiteSettings(t, db, "wal")
		db.SetMaxIdleConns(0)
		checkSQLiteSettings(t, db, "wal")
		require.Greater(t, db.Stats().MaxIdleClosed, int64(0))
	}
	ok, err := s.IsTokenRevoked("kept")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestSQLitePrivateMemory(t *testing.T) {
	for i := 0; i < 2; i++ {
		s, err := NewSQLiteStore(SQLiteStoreConfig{Path: ":memory:"})
		require.NoError(t, err)
		defer s.Close()
		checkSQLiteSettings(t, s.db, "memory")
		n, err := s.CountRevokedTokens()
		require.NoError(t, err)
		require.Zero(t, n)
		require.NoError(t, s.SaveRevokedToken("memory", time.Time{}))
		n, err = s.CountRevokedTokens()
		require.NoError(t, err)
		require.Equal(t, 1, n)
	}
}

func TestSQLiteLegacyTeamMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := openSQLite(path)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `CREATE TABLE teams(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL,tokens INTEGER DEFAULT 0);
 INSERT INTO teams VALUES ('old', 1234, 7);`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	for i := 0; i < 2; i++ {
		s, err := NewSQLiteStore(SQLiteStoreConfig{Path: path})
		require.NoError(t, err)
		team, err := s.GetTeam("old")
		require.NoError(t, err)
		require.Equal(t, int64(1234), team.CreatedAt.Unix())
		require.Equal(t, 7, team.Tokens)
		require.Equal(t, int64(i), team.RevokedVersion)
		team.RevokedVersion++
		require.NoError(t, s.SaveTeam(team))
		require.NoError(t, s.Close())
	}
}

func TestSQLiteSharedWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	s, err := NewSQLiteStore(SQLiteStoreConfig{Path: path})
	require.NoError(t, err)
	defer s.Close()
	a, err := NewSQLiteAuditStore(SQLiteAuditStoreConfig{Path: path})
	require.NoError(t, err)
	defer a.Close()
	const workers, rounds = 6, 40
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			for j := range rounds {
				id := fmt.Sprintf("%d-%d", i, j)
				if opErr := s.SaveRevokedToken(id, time.Time{}); opErr != nil {
					errs <- opErr
					return
				}
				if opErr := a.Store(AuditEvent{Timestamp: time.Now(), Type: EventTokenRevoked, SessionID: id}); opErr != nil {
					errs <- opErr
					return
				}
				if ok, opErr := s.IsTokenRevoked(id); opErr != nil || !ok {
					errs <- fmt.Errorf("revoked %v: %v", ok, opErr)
					return
				}
				if events, opErr := a.Query(AuditQuery{SessionID: id}); opErr != nil || len(events) != 1 {
					errs <- fmt.Errorf("events %d: %v", len(events), opErr)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	n, err := s.CountRevokedTokens()
	require.NoError(t, err)
	require.Equal(t, workers*rounds, n)
	events, err := a.Query(AuditQuery{Limit: workers*rounds + 1})
	require.NoError(t, err)
	require.Len(t, events, workers*rounds)
}
