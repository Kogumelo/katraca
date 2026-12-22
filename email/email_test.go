package email_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kogumelo/katraca"
	"github.com/Kogumelo/katraca/email"
	"github.com/Kogumelo/katraca/email/emailtest"
)

func TestMemoryContract(t *testing.T) {
	skipped := contractSkips(t, func() email.Store { return email.NewMemory() })
	if len(skipped) > 0 {
		t.Errorf("Memory implements everything, no case should be skipped: %q", skipped)
	}
}

// A Store without the optional interfaces passes the contract, and only the
// cases that need the missing interface are skipped.
func TestContractSkipsOptionalInterfaces(t *testing.T) {
	const (
		daily    = "daily limit does not lock the owner out"
		locks    = "global limit locks codes across addresses"
		last     = "the last attempt under the global limit still gets in"
		fallback = "global limit does not lock the owner out"
		observe  = "observe reports each limit once, with the normalized email"
	)
	// Embedding the interfaces hides Memory's other methods.
	for _, c := range []struct {
		name     string
		newStore func() email.Store
		want     []string
	}{
		{"only Store", func() email.Store {
			return struct{ email.Store }{email.NewMemory()}
		}, []string{daily, locks, last, fallback, observe}},
		{"without GlobalAttemptCounter", func() email.Store {
			m := email.NewMemory()
			return struct {
				email.Store
				email.AttemptCounter
			}{m, m}
		}, []string{locks, last, fallback, observe}},
		{"without AttemptCounter", func() email.Store {
			m := email.NewMemory()
			return struct {
				email.Store
				email.GlobalAttemptCounter
			}{m, m}
		}, []string{daily, fallback, observe}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var want []string
			for _, w := range c.want {
				want = append(want, t.Name()+"/"+strings.ReplaceAll(w, " ", "_"))
			}
			if got := contractSkips(t, c.newStore); !slices.Equal(got, want) {
				t.Errorf("skipped cases:\n got %q\nwant %q", got, want)
			}
		})
	}
}

// contractSkips runs the contract and returns the names of the subtests it
// skipped, in order.
func contractSkips(t *testing.T, newStore func() email.Store) []string {
	var skipped []string
	emailtest.Contract(t, func(t *testing.T) email.Store {
		t.Cleanup(func() {
			if t.Skipped() {
				skipped = append(skipped, t.Name())
			}
		})
		return newStore()
	})
	return skipped
}

func TestInvalidAddress(t *testing.T) {
	p, _ := email.New(email.NewMemory(), &emailtest.Inbox{}, testConfig())
	for _, e := range []string{"", "ana", "ana@x", "Ana <ana@x.com>", "a@x.com\r\nBcc: b@y.com", "a@x.com, b@y.com"} {
		if err := p.SendLink(context.Background(), e, email.SignIn); !errors.Is(err, katraca.ErrInvalidEmail) {
			t.Errorf("%q: want ErrInvalidEmail, got %v", e, err)
		}
	}
}

func TestUnknownPurpose(t *testing.T) {
	p, _ := email.New(email.NewMemory(), &emailtest.Inbox{}, testConfig())
	if err := p.SendLink(context.Background(), "a@b.com", "whatever"); err == nil {
		t.Fatal("unknown purpose should fail")
	}
}

// Without the server key, whoever reads the database finds the live code by
// trying the million codes against the hash. The key is required.
func TestNoKeyNoProver(t *testing.T) {
	if _, err := email.New(email.NewMemory(), &emailtest.Inbox{}, email.Config{}); !errors.Is(err, email.ErrShortKey) {
		t.Fatalf("no key: want ErrShortKey, got %v", err)
	}
	short := email.Config{Key: make([]byte, email.MinKeySize-1)}
	if _, err := email.New(email.NewMemory(), &emailtest.Inbox{}, short); !errors.Is(err, email.ErrShortKey) {
		t.Fatalf("short key: want ErrShortKey, got %v", err)
	}
}

// spy keeps the last Issuance, as the database would see it.
type spy struct {
	*email.Memory
	last email.Issuance
}

func (s *spy) Issue(ctx context.Context, x email.Issuance, max int, since time.Time) error {
	s.last = x
	return s.Memory.Issue(ctx, x, max, since)
}

// The stored hash does not come out of what is in the database alone:
// trying the million codes against sha256(id:code) finds nothing.
func TestCodeHashNeedsTheKey(t *testing.T) {
	s := &spy{Memory: email.NewMemory()}
	in := &emailtest.Inbox{}
	p, err := email.New(s, in, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.SendCode(ctx, "ana@example.com", email.SignIn); err != nil {
		t.Fatal(err)
	}
	code := in.Last(t).Code
	for i := 0; i < 1_000_000; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s:%06d", s.last.ID, i)))
		if bytes.Equal(h[:], s.last.Hash) {
			t.Fatalf("code %06d (sent %s) came out of the database without the key", i, code)
		}
	}
}
