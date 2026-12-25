package store_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	zaphttp "zap-proto.io/http"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/store"
)

// A served store gives up on a read the server says nothing to after ReadTimeout,
// whether it was prepared on the way or not.
func TestAServedStoreBoundsItsReads(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var silent atomic.Bool
	release := make(chan struct{})
	srv := &zaphttp.Server{Handler: func(c *fasthttp.RequestCtx) {
		if silent.Load() {
			<-release
		}
		c.SetStatusCode(200)
		c.SetBodyString(`[]`)
	}}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { close(release); _ = ln.Close() })

	for name, open := range map[string]func(string, string, string) (orm.DB, error){
		"prepared": store.Serve, "connected": store.ConnectServing,
	} {
		silent.Store(false)
		db, err := open("sql", "", ln.Addr().String())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		silent.Store(true)
		start := time.Now()
		_, err = store.GetUserByName(context.Background(), db, "hanzo", "alice")
		if d := time.Since(start); err == nil || d < store.ReadTimeout || d > store.ReadTimeout+2*time.Second {
			t.Errorf("%s: %v after %v", name, err, d)
		}
		_ = db.Close()
	}
}
