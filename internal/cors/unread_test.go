package cors

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/pkg/schema"
)

// A load that fails is told to the request that waited for it, and the store is
// not asked again for a while: what is held answers.
func TestAFailedLoadIsAskedOnce(t *testing.T) {
	_ = schema.Kinds()
	store, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{Path: filepath.Join(t.TempDir(), "cors.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db := &faultdb.DB{DB: store}
	db.Fail("", "", 0, errors.New("read timed out"))
	reg := &registry{db: db, ttl: time.Minute}
	if ok, err := reg.allowed(context.Background(), "https://theirs.example"); ok || err == nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, err := reg.allowed(context.Background(), "https://theirs.example"); ok || err != nil || db.Failed() != 1 {
		t.Fatalf("second: %v %v after %d reads", ok, err, db.Failed())
	}
	db.Fail("", "", 0, nil)
	reg.failed = time.Now().Add(-retry)
	if _, err := reg.allowed(context.Background(), "https://theirs.example"); err != nil {
		t.Fatal(err)
	}
}
