package sessions

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/fiber/v3"

	"hanzo.ai/iam/pkg/schema"
)

// between runs meanwhile once, after the first read of a session row and before
// the reader writes it. meanwhile is given a moment to finish: a reader holding
// the row keeps it waiting.
type between struct {
	orm.DB
	once      *sync.Once
	meanwhile func()
	done      chan struct{}
}

func (b between) then() {
	b.once.Do(func() {
		go func() { defer close(b.done); b.meanwhile() }()
		select {
		case <-b.done:
		case <-time.After(300 * time.Millisecond):
		}
	})
}

func (b between) Query(kind string) orm.Query {
	q := b.DB.Query(kind)
	if kind != "sessions" {
		return q
	}
	return read{q, b}
}

// read is a lookup by id that runs meanwhile once it has its answer.
type read struct {
	orm.Query
	of between
}

func (r read) ById(id string, dst any) (orm.Key, bool, error) {
	key, ok, err := r.Query.ById(id, dst)
	r.of.then()
	return key, ok, err
}

func (b between) RunInTransaction(ctx context.Context, fn func(orm.DB) error) error {
	return b.DB.RunInTransaction(ctx, func(tx orm.DB) error { return fn(within{tx, b}) })
}

type within struct {
	orm.DB
	of between
}

func (w within) GetForUpdate(ctx context.Context, key orm.Key, dst any) error {
	err := w.DB.GetForUpdate(ctx, key, dst)
	if key.Kind() == "sessions" {
		w.of.then()
	}
	return err
}

// A sign-in that read the list before a sign-out wrote it does not put the ended
// id back.
func TestASignInDoesNotPutBackAnEndedSession(t *testing.T) {
	ends := map[string]func(t *testing.T, db orm.DB){
		"a sign-out": func(t *testing.T, db orm.DB) {
			if err := revokeSID(db, "hanzo", "dave", "app", "old"); err != nil {
				t.Error(err)
			}
		},
		"a factor change": func(t *testing.T, db orm.DB) {
			app := fiber.New()
			app.Get("/", func(c fiber.Ctx) error { return RevokeOthers(c.Context(), c, db, "hanzo", "dave") })
			if err := ask(app); err != nil {
				t.Error(err)
			}
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			db := newDB(t)
			if err := registerSID(db, "hanzo", "dave", "app", "old"); err != nil {
				t.Fatal(err)
			}
			slow := between{DB: db, once: new(sync.Once), done: make(chan struct{}), meanwhile: func() { end(t, db) }}
			if err := registerSID(slow, "hanzo", "dave", "app", "new"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-slow.done:
			case <-time.After(10 * time.Second):
				t.Fatal("the other write never ran")
			}
			s, err := orm.Get[schema.Session](db, sessionID("hanzo", "dave", "app"))
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(s.SessionId, "old") {
				t.Errorf("the ended session is listed again: %v", s.SessionId)
			}
		})
	}
}

func ask(app *fiber.App) error {
	resp, err := app.Test(httptest.NewRequest("GET", "/", nil))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// A row that cannot be decoded does not keep the person's other sessions alive.
func TestABrokenSessionRowDoesNotStopAnEviction(t *testing.T) {
	db := newDB(t)
	for _, app := range []string{"a", "c"} {
		if err := registerSID(db, "hanzo", "dave", app, "sid-"+app); err != nil {
			t.Fatal(err)
		}
	}
	bad := map[string]any{"owner": "hanzo", "name": "dave", "application": "b", "createdTime": 5}
	if _, err := db.Put(context.Background(), db.NewKey("sessions", "hanzo/dave/b", 0, nil), &bad); err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Get("/", func(c fiber.Ctx) error { return RevokeOthers(c.Context(), c, db, "hanzo", "dave") })
	if err := ask(app); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "c"} {
		s, err := orm.Get[schema.Session](db, sessionID("hanzo", "dave", name))
		if err != nil || len(s.SessionId) != 0 {
			t.Errorf("%s: %v %v", name, s, err)
		}
	}
	if _, err := orm.Get[schema.Session](db, sessionID("hanzo", "dave", "b")); !errors.Is(err, orm.ErrNotFound) {
		t.Errorf("the broken row is still there: %v", err)
	}
}
