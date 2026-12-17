//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appdb "github.com/nexspence-oss/nexspence/internal/db"
	"github.com/nexspence-oss/nexspence/internal/testutil/pgtest"
)

// freshDatabase creates an empty database on the pgtest server and returns
// its DSN. Migration 041's Down rewrites the blob_stores CHECK, so it must
// not run against the pool every other test of this package shares.
func freshDatabase(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	shared := pgtest.Pool(t)
	suffix := make([]byte, 4)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	name := "mig041_" + hex.EncodeToString(suffix)
	_, err = shared.Exec(ctx, "CREATE DATABASE "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = shared.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u, err := url.Parse(shared.Config().ConnString())
	require.NoError(t, err)
	u.Path = "/" + name
	return u.String()
}

// schemaFingerprint lists every column and constraint of the public schema,
// validation state included — the part of pg_dump --schema-only a CHECK
// rewrite can change.
func schemaFingerprint(t *testing.T, p *pgxpool.Pool) string {
	t.Helper()
	rows, err := p.Query(context.Background(), `
		SELECT 'col ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' || COALESCE(column_default, '')
		  FROM information_schema.columns WHERE table_schema = 'public'
		UNION ALL
		SELECT 'con ' || rel.relname || '.' || con.conname || ' ' || pg_get_constraintdef(con.oid) || ' valid=' || con.convalidated
		  FROM pg_constraint con JOIN pg_class rel ON rel.oid = con.conrelid
		  JOIN pg_namespace ns ON ns.oid = rel.relnamespace WHERE ns.nspname = 'public'
		ORDER BY 1`)
	require.NoError(t, err)
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		lines = append(lines, line)
	}
	require.NoError(t, rows.Err())
	return strings.Join(lines, "\n")
}

// typeCheck returns the blob_stores type CHECK and whether it is validated.
func typeCheck(t *testing.T, p *pgxpool.Pool) string {
	t.Helper()
	var def string
	require.NoError(t, p.QueryRow(context.Background(), `
		SELECT pg_get_constraintdef(oid) || ' valid=' || convalidated FROM pg_constraint
		 WHERE conname = 'blob_stores_type_check' AND conrelid = 'blob_stores'::regclass`).Scan(&def))
	return def
}

func insertStore(ctx context.Context, p *pgxpool.Pool, name, typ string) error {
	_, err := p.Exec(ctx, `INSERT INTO blob_stores (name, type, config) VALUES ($1, $2, '{}'::jsonb)`, name, typ)
	return err
}

// CA22: 041 admits gcs blob stores; its Down goes back to the CHECK of 033's
// Up (azure included) as NOT VALID, without failing and keeping the gcs rows,
// and Up/Down/Up leaves the schema as it was.
func TestMigration041_UpDownUp(t *testing.T) {
	ctx := context.Background()
	dsn := freshDatabase(t)
	require.NoError(t, appdb.Migrate(dsn, "up"))
	p, err := appdb.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(p.Close)

	afterUp := schemaFingerprint(t, p)
	assert.Equal(t, "CHECK ((type = ANY (ARRAY['local'::text, 's3'::text, 'group'::text, 'azure'::text, 'gcs'::text]))) valid=true", typeCheck(t, p))

	require.NoError(t, insertStore(ctx, p, "t50-gcs", "gcs"), "041 admits gcs")
	require.Error(t, insertStore(ctx, p, "t50-foo", "foo"), "the CHECK still refuses unknown types")
	require.NoError(t, insertStore(ctx, p, "t50-azure", "azure"))

	// Down reverts the last migration only: 041.
	require.NoError(t, appdb.Migrate(dsn, "down"), "the Down must not fail on gcs rows")
	var gcsRows int
	require.NoError(t, p.QueryRow(ctx, `SELECT count(*) FROM blob_stores WHERE type = 'gcs'`).Scan(&gcsRows))
	assert.Equal(t, 1, gcsRows, "the Down keeps the gcs rows")
	assert.Equal(t, "CHECK ((type = ANY (ARRAY['local'::text, 's3'::text, 'group'::text, 'azure'::text]))) NOT VALID valid=false", typeCheck(t, p),
		"the Down restores 033's Up, azure included, without validating")

	assert.Error(t, insertStore(ctx, p, "t50-gcs-2", "gcs"), "after the Down new gcs rows are refused")
	assert.NoError(t, insertStore(ctx, p, "t50-azure-2", "azure"), "after the Down azure rows are still accepted")
	_, err = p.Exec(ctx, `UPDATE blob_stores SET used_bytes = used_bytes + 1 WHERE name = 't50-azure'`)
	assert.NoError(t, err, "after the Down azure rows can still be updated")

	// Recorded, not asserted by the spec: a NOT VALID CHECK is still
	// evaluated on the new version of every updated row.
	_, err = p.Exec(ctx, `UPDATE blob_stores SET used_bytes = used_bytes + 1 WHERE name = 't50-gcs'`)
	t.Logf("CA22 UPDATE used_bytes on the gcs row after the Down: %s", outcome(err))
	assert.Error(t, err, "expected like azure after 033's Down")

	// Up again: the gcs row passes the widened CHECK, which is validated.
	_, err = p.Exec(ctx, `DELETE FROM blob_stores WHERE name = 't50-azure-2'`)
	require.NoError(t, err)
	require.NoError(t, appdb.Migrate(dsn, "up"))
	assert.True(t, afterUp == schemaFingerprint(t, p), "Up/Down/Up leaves the schema as Up did")
	assert.NoError(t, insertStore(ctx, p, "t50-gcs-3", "gcs"))
}

func outcome(err error) string {
	if err == nil {
		return "succeeded"
	}
	return fmt.Sprintf("failed (%v)", err)
}
