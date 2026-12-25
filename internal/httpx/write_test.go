package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"testing"

	"hanzo.ai/orm"
)

func TestWhatBecameOfAWrite(t *testing.T) {
	var row struct{ ClientId string }
	broken := json.Unmarshal([]byte(`{"ClientId":5}`), &row)
	for _, c := range []struct {
		err    error
		status int // 0: neither
	}{
		{fmt.Errorf("%w: reset", orm.ErrUnconfirmed), 504},
		{fmt.Errorf("x: %w", Fault(orm.ErrUnconfirmed)), 504},
		{context.DeadlineExceeded, 503},
		{&net.OpError{Op: "dial", Err: errors.New("refused")}, 503},
		{fmt.Errorf("x: %w", orm.ErrSerializationFailure), 503},
		{broken, 0},
		{errors.New("name taken"), 0},
		{nil, 0},
	} {
		got := 0
		if a := Unwritten(c.err); a != nil {
			got = a.StatusCode()
		}
		if got != c.status {
			t.Errorf("%v: %d, want %d", c.err, got, c.status)
		}
	}
}
