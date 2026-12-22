// Package emailtest checks whether an email.Store honors the contract:
// expiry, single use, per-address limit, attempt limit and purpose. Whoever
// writes their own Store runs Contract against it.
package emailtest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kogumelo/katraca"
	"github.com/Kogumelo/katraca/email"
)

// Clock is a test clock that only moves when told to.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// Inbox is a Mailer that keeps the messages instead of sending them.
type Inbox struct {
	mu       sync.Mutex
	Messages []email.Message
}

func (in *Inbox) Send(_ context.Context, m email.Message) error {
	in.mu.Lock()
	in.Messages = append(in.Messages, m)
	in.mu.Unlock()
	return nil
}

// Last returns the last message delivered.
func (in *Inbox) Last(t testing.TB) email.Message {
	t.Helper()
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.Messages) == 0 {
		t.Fatal("no message delivered")
	}
	return in.Messages[len(in.Messages)-1]
}

// Contract runs the cases against new Stores, one per subtest. The store
// may share the database between subtests: each one uses its own addresses.
//
// The cases of an optional feature are skipped, with a message, if the Store
// does not implement its interface: email.AttemptCounter for LinkFallback,
// email.GlobalAttemptCounter for GlobalLimit.
func Contract(t *testing.T, newStore func(t *testing.T) email.Store) {
	ctx := context.Background()
	setup := func(t *testing.T, opts ...func(*email.Config)) (*email.Prover, *Inbox, *Clock) {
		// The clock starts from the real now, rounded: a database Store
		// may stamp with its own clock, and the test should not fight
		// that.
		c := &Clock{t: time.Now().Truncate(time.Second)}
		in := &Inbox{}
		cfg := email.Config{Now: c.Now, Key: []byte("test key, never use in production")}
		for _, o := range opts {
			o(&cfg)
		}
		s := newStore(t)
		if _, ok := s.(email.AttemptCounter); cfg.LinkFallback && !ok {
			t.Skip("Store does not implement email.AttemptCounter: LinkFallback cases skipped")
		}
		if _, ok := s.(email.GlobalAttemptCounter); cfg.GlobalLimit > 0 && !ok {
			t.Skip("Store does not implement email.GlobalAttemptCounter: GlobalLimit cases skipped")
		}
		p, err := email.New(s, in, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return p, in, c
	}
	address := func(t *testing.T) string {
		return "Person." + time.Now().Format("150405.000000000") + "@Example.com"
	}

	t.Run("link is valid once and gives a verified email", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendLink(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		m := in.Last(t)
		if m.Kind != email.Link || m.Token == "" || m.Code != "" {
			t.Fatalf("wrong link message: %+v", m)
		}
		id, err := p.VerifyLink(ctx, m.Token, email.SignIn)
		if err != nil {
			t.Fatal(err)
		}
		norm, _ := katraca.NormalizeEmail(addr)
		if id.Provider != "email" || id.ID != norm || id.Email != norm || !id.EmailVerified {
			t.Fatalf("wrong identity: %+v", id)
		}
		if _, err := p.VerifyLink(ctx, m.Token, email.SignIn); !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("second use: want ErrRejected, got %v", err)
		}
	})

	t.Run("expired link", func(t *testing.T) {
		p, in, c := setup(t)
		if err := p.SendLink(ctx, address(t), email.SignIn); err != nil {
			t.Fatal(err)
		}
		c.Advance(15*time.Minute + time.Second)
		_, err := p.VerifyLink(ctx, in.Last(t).Token, email.SignIn)
		if !errors.Is(err, katraca.ErrExpired) || !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("want ErrExpired, got %v", err)
		}
	})

	t.Run("link for another purpose is not valid", func(t *testing.T) {
		p, in, _ := setup(t)
		if err := p.SendLink(ctx, address(t), email.Confirm); err != nil {
			t.Fatal(err)
		}
		tok := in.Last(t).Token
		if _, err := p.VerifyLink(ctx, tok, email.Reset); !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("want ErrRejected, got %v", err)
		}
		// And the wrong attempt did not consume it.
		if _, err := p.VerifyLink(ctx, tok, email.Confirm); err != nil {
			t.Fatalf("the confirm link should be valid: %v", err)
		}
	})

	t.Run("tampered token", func(t *testing.T) {
		p, _, _ := setup(t)
		for _, tok := range []string{"", "abc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
			if _, err := p.VerifyLink(ctx, tok, email.SignIn); !errors.Is(err, katraca.ErrRejected) {
				t.Fatalf("token %q: want ErrRejected, got %v", tok, err)
			}
		}
	})

	t.Run("per-address limit adds up links and codes", func(t *testing.T) {
		p, _, c := setup(t)
		addr := address(t)
		if err := p.SendLink(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		if err := p.SendCode(ctx, addr, email.Reset); err != nil {
			t.Fatal(err)
		}
		// Different purpose, same address: the limit belongs to the address.
		if err := p.SendLink(ctx, addr, email.Confirm); err != nil {
			t.Fatal(err)
		}
		if err := p.SendLink(ctx, addr, email.SignIn); !errors.Is(err, katraca.ErrTooManyRequests) {
			t.Fatalf("fourth request: want ErrTooManyRequests, got %v", err)
		}
		// Another address is not affected.
		if err := p.SendLink(ctx, "other."+addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		c.Advance(15*time.Minute + time.Second)
		if err := p.SendLink(ctx, addr, email.SignIn); err != nil {
			t.Fatalf("after the window it should pass: %v", err)
		}
	})

	t.Run("code is valid once", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.Reset); err != nil {
			t.Fatal(err)
		}
		m := in.Last(t)
		if m.Kind != email.Code || len(m.Code) != 6 || m.Token != "" {
			t.Fatalf("wrong code message: %+v", m)
		}
		// With a space in the middle, as the person types it.
		id, err := p.VerifyCode(ctx, addr, m.Code[:3]+" "+m.Code[3:], email.Reset)
		if err != nil {
			t.Fatal(err)
		}
		if !id.EmailVerified {
			t.Fatal("the right code should verify the email")
		}
		if _, err := p.VerifyCode(ctx, addr, m.Code, email.Reset); !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("second use: want ErrRejected, got %v", err)
		}
	})

	t.Run("attempt limit", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		right := in.Last(t).Code
		wrong := "000000"
		if right == wrong {
			wrong = "111111"
		}
		for i := 0; i < 6; i++ {
			if _, err := p.VerifyCode(ctx, addr, wrong, email.SignIn); !errors.Is(err, katraca.ErrRejected) {
				t.Fatalf("attempt %d: want ErrRejected, got %v", i+1, err)
			}
		}
		_, err := p.VerifyCode(ctx, addr, right, email.SignIn)
		if !errors.Is(err, katraca.ErrTooManyAttempts) {
			t.Fatalf("right code after the limit: want ErrTooManyAttempts, got %v", err)
		}
	})

	t.Run("expired code", func(t *testing.T) {
		p, in, c := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		c.Advance(15*time.Minute + time.Second)
		_, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn)
		if !errors.Is(err, katraca.ErrExpired) {
			t.Fatalf("want ErrExpired, got %v", err)
		}
	})

	// The deadline is exclusive: valid one second before it, expired on it.
	t.Run("link and code are valid until the last second", func(t *testing.T) {
		p, in, c := setup(t)
		addr := address(t)
		if err := p.SendLink(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		late := in.Last(t).Token
		if err := p.SendLink(ctx, addr, email.Confirm); err != nil {
			t.Fatal(err)
		}
		onTime := in.Last(t).Token
		if err := p.SendCode(ctx, addr, email.Reset); err != nil {
			t.Fatal(err)
		}
		code := in.Last(t).Code
		c.Advance(15*time.Minute - time.Second)
		if _, err := p.VerifyLink(ctx, onTime, email.Confirm); err != nil {
			t.Fatalf("link one second before the deadline: %v", err)
		}
		if _, err := p.VerifyCode(ctx, addr, code, email.Reset); err != nil {
			t.Fatalf("code one second before the deadline: %v", err)
		}
		c.Advance(time.Second)
		if _, err := p.VerifyLink(ctx, late, email.SignIn); !errors.Is(err, katraca.ErrExpired) {
			t.Fatalf("link on the deadline: want ErrExpired, got %v", err)
		}
	})

	t.Run("the last attempt of each limit still gets in", func(t *testing.T) {
		p, in, c := setup(t)
		addr := address(t)
		// Code limit: five wrong guesses, and the sixth, right, is valid.
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			p.VerifyCode(ctx, addr, wrongFor(in.Last(t).Code), email.SignIn)
		}
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn); err != nil {
			t.Fatalf("right code on the 6th attempt: %v", err)
		}
		// Daily limit: 23 more wrong guesses make 29 in the day, and the
		// 30th, right, is valid.
		for i := 0; i < 5; i++ {
			c.Advance(16 * time.Minute)
			if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
				t.Fatal(err)
			}
			for j := 0; j < 6 && 6+i*6+j < 29; j++ {
				p.VerifyCode(ctx, addr, wrongFor(in.Last(t).Code), email.SignIn)
			}
		}
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn); err != nil {
			t.Fatalf("right code on the 30th attempt of the day: %v", err)
		}
	})

	t.Run("configured deadline and attempts are honored", func(t *testing.T) {
		p, in, c := setup(t, func(cfg *email.Config) {
			cfg.CodeTTL = 2 * time.Minute
			cfg.MaxAttempts = 2
		})
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		p.VerifyCode(ctx, addr, wrongFor(in.Last(t).Code), email.SignIn)
		p.VerifyCode(ctx, addr, wrongFor(in.Last(t).Code), email.SignIn)
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn); !errors.Is(err, katraca.ErrTooManyAttempts) {
			t.Fatalf("right code after MaxAttempts 2: want ErrTooManyAttempts, got %v", err)
		}
		if err := p.SendCode(ctx, addr, email.Confirm); err != nil {
			t.Fatal(err)
		}
		c.Advance(2 * time.Minute)
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.Confirm); !errors.Is(err, katraca.ErrExpired) {
			t.Fatalf("code after CodeTTL 2 min: want ErrExpired, got %v", err)
		}
	})

	t.Run("new code drops the previous one and resets attempts", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		old := in.Last(t).Code
		for i := 0; i < 5; i++ {
			p.VerifyCode(ctx, addr, "999999", email.SignIn)
		}
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		fresh := in.Last(t).Code
		if old != fresh {
			if _, err := p.VerifyCode(ctx, addr, old, email.SignIn); !errors.Is(err, katraca.ErrRejected) {
				t.Fatalf("old code: want ErrRejected, got %v", err)
			}
		}
		if _, err := p.VerifyCode(ctx, addr, fresh, email.SignIn); err != nil {
			t.Fatalf("the new code should be valid: %v", err)
		}
	})

	t.Run("code for another purpose or another address is not valid", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.Confirm); err != nil {
			t.Fatal(err)
		}
		code := in.Last(t).Code
		if _, err := p.VerifyCode(ctx, addr, code, email.SignIn); !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("another purpose: want ErrRejected, got %v", err)
		}
		if _, err := p.VerifyCode(ctx, "x"+addr, code, email.Confirm); !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("another address: want ErrRejected, got %v", err)
		}
	})

	t.Run("two simultaneous clicks, one wins", func(t *testing.T) {
		p, in, _ := setup(t)
		if err := p.SendLink(ctx, address(t), email.SignIn); err != nil {
			t.Fatal(err)
		}
		tok := in.Last(t).Token
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := p.VerifyLink(ctx, tok, email.SignIn); err == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("%d clicks won; want 1", ok)
		}
	})

	t.Run("limit holds with simultaneous attempts", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		right := in.Last(t).Code
		wrong := "000000"
		if right == wrong {
			wrong = "111111"
		}
		// Each attempt must see the sum of the others: with a lost count,
		// twenty guesses at the same time would pass as six.
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.VerifyCode(ctx, addr, wrong, email.SignIn)
			}()
		}
		wg.Wait()
		if _, err := p.VerifyCode(ctx, addr, right, email.SignIn); !errors.Is(err, katraca.ErrTooManyAttempts) {
			t.Fatalf("right code after 20 simultaneous guesses: want ErrTooManyAttempts, got %v", err)
		}
	})

	t.Run("simultaneous right code, one wins", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		code := in.Last(t).Code
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := p.VerifyCode(ctx, addr, code, email.SignIn); err == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("%d verifications won; want 1", ok)
		}
	})

	t.Run("daily guess limit per address", func(t *testing.T) {
		p, in, c := setup(t)
		addr := address(t)
		// Five codes, one every 16 minutes (outside the send limit
		// window), with six wrong guesses each: thirty in the day.
		for i := 0; i < 5; i++ {
			if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
				t.Fatal(err)
			}
			wrong := "000000"
			if in.Last(t).Code == wrong {
				wrong = "111111"
			}
			for j := 0; j < 6; j++ {
				p.VerifyCode(ctx, addr, wrong, email.SignIn)
			}
			c.Advance(16 * time.Minute)
		}
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn); !errors.Is(err, katraca.ErrTooManyAttempts) {
			t.Fatalf("after 30 guesses in the day: want ErrTooManyAttempts, got %v", err)
		}
		// Once the day is over, it is valid again.
		c.Advance(24 * time.Hour)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn); err != nil {
			t.Fatalf("on the next day it should be valid: %v", err)
		}
	})

	t.Run("daily limit does not lock the owner out", func(t *testing.T) {
		p, in, c := setup(t, func(cfg *email.Config) { cfg.LinkFallback = true })
		addr := address(t)
		// Someone who knows the address spends the day's guesses: six
		// codes, one every 16 minutes, 31 wrong guesses in all.
		for i := 0; i < 6; i++ {
			if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
				t.Fatal(err)
			}
			wrong := "000000"
			if in.Last(t).Code == wrong {
				wrong = "111111"
			}
			for j := 0; j < 6 && i*6+j < 31; j++ {
				p.VerifyCode(ctx, addr, wrong, email.SignIn)
			}
			c.Advance(16 * time.Minute)
		}
		// The owner asks for a code and signs in with what reached the
		// mailbox.
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		m := in.Last(t)
		var id katraca.Identity
		var err error
		if m.Kind == email.Link {
			if !m.Fallback {
				t.Fatalf("link past the daily limit should say it is a fallback: %+v", m)
			}
			id, err = p.VerifyLink(ctx, m.Token, email.SignIn)
		} else {
			id, err = p.VerifyCode(ctx, addr, m.Code, email.SignIn)
		}
		if err != nil {
			t.Fatalf("the owner should sign in after 31 wrong guesses: %v", err)
		}
		if !id.EmailVerified {
			t.Fatal("the owner should get a verified email")
		}
		// The guesser, who does not read the mailbox, still gets nothing:
		// codes stay locked, even the right one.
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		if _, err := p.VerifyCode(ctx, addr, "123456", email.SignIn); !errors.Is(err, katraca.ErrTooManyAttempts) && !errors.Is(err, katraca.ErrRejected) {
			t.Fatalf("guess past the daily limit: want a refusal, got %v", err)
		}
	})

	t.Run("daily limit gives a distinct error", func(t *testing.T) {
		p, in, c := setup(t)
		addr := address(t)
		for i := 0; i < 5; i++ {
			if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
				t.Fatal(err)
			}
			for j := 0; j < 6; j++ {
				p.VerifyCode(ctx, addr, "000000", email.SignIn)
			}
			c.Advance(16 * time.Minute)
		}
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		_, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn)
		if !errors.Is(err, email.ErrDailyLimit) || !errors.Is(err, katraca.ErrTooManyAttempts) {
			t.Fatalf("want ErrDailyLimit wrapping ErrTooManyAttempts, got %v", err)
		}
	})

	// The global limit adds up every address, and a database Store may
	// hold other subtests' (and other runs') codes. These subtests move
	// the clock to a minute far ahead (see futureMinute) and use a
	// one-minute window, so the sum sees only their own attempts.
	global := func(t *testing.T, opts ...func(*email.Config)) (*email.Prover, *Inbox, *Clock) {
		opts = append([]func(*email.Config){func(cfg *email.Config) {
			cfg.GlobalLimit = 10
			cfg.GlobalWindow = time.Minute
		}}, opts...)
		p, in, c := setup(t, opts...)
		c.mu.Lock()
		c.t = futureMinute()
		c.mu.Unlock()
		return p, in, c
	}
	// guess sends a code to a new address and spends n wrong guesses on it.
	guess := func(t *testing.T, p *email.Prover, in *Inbox, addr string, n int) {
		t.Helper()
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		wrong := "000000"
		if in.Last(t).Code == wrong {
			wrong = "111111"
		}
		for i := 0; i < n; i++ {
			p.VerifyCode(ctx, addr, wrong, email.SignIn)
		}
	}

	t.Run("global limit locks codes across addresses", func(t *testing.T) {
		p, in, _ := global(t)
		// Four addresses, three guesses each: each far below the daily
		// limit, 12 in all, past the global limit of 10.
		for i := 0; i < 4; i++ {
			guess(t, p, in, address(t), 3)
		}
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		m := in.Last(t)
		if m.Kind != email.Code {
			t.Fatalf("without LinkFallback SendCode sends a code: %+v", m)
		}
		_, err := p.VerifyCode(ctx, addr, m.Code, email.SignIn)
		if !errors.Is(err, email.ErrGlobalLimit) || !errors.Is(err, katraca.ErrTooManyAttempts) {
			t.Fatalf("right code past the global limit: want ErrGlobalLimit wrapping ErrTooManyAttempts, got %v", err)
		}
	})

	t.Run("the last attempt under the global limit still gets in", func(t *testing.T) {
		p, in, _ := global(t)
		// Three addresses, three guesses each: nine, and the tenth, right,
		// is valid.
		for i := 0; i < 3; i++ {
			guess(t, p, in, address(t), 3)
		}
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		if _, err := p.VerifyCode(ctx, addr, in.Last(t).Code, email.SignIn); err != nil {
			t.Fatalf("right code on the 10th attempt of the global limit: %v", err)
		}
	})

	t.Run("global limit does not lock the owner out", func(t *testing.T) {
		p, in, _ := global(t, func(cfg *email.Config) { cfg.LinkFallback = true })
		for i := 0; i < 4; i++ {
			guess(t, p, in, address(t), 3)
		}
		addr := address(t)
		if err := p.SendCode(ctx, addr, email.SignIn); err != nil {
			t.Fatal(err)
		}
		m := in.Last(t)
		if m.Kind != email.Link || !m.Fallback {
			t.Fatalf("past the global limit SendCode should send a fallback link: %+v", m)
		}
		id, err := p.VerifyLink(ctx, m.Token, email.SignIn)
		if err != nil {
			t.Fatalf("the owner should sign in by the link: %v", err)
		}
		if !id.EmailVerified {
			t.Fatal("the owner should get a verified email")
		}
	})

	t.Run("observe reports each limit once, with the normalized email", func(t *testing.T) {
		var mu sync.Mutex
		var events []email.Event
		p, in, _ := global(t, func(cfg *email.Config) {
			cfg.DailyLimit = 5
			cfg.LinkFallback = true
			cfg.Observe = func(_ context.Context, e email.Event) {
				mu.Lock()
				events = append(events, e)
				mu.Unlock()
			}
		})
		a, b, d := " A."+address(t)+" ", "B."+address(t), "D."+address(t)
		guess(t, p, in, a, 6)                        // daily limit reached on the 5th; 6 in all
		guess(t, p, in, b, 4)                        // global limit reached on the 10th
		p.VerifyCode(ctx, a, "000000", email.SignIn) // 11 in all
		if err := p.SendCode(ctx, d, email.SignIn); err != nil {
			t.Fatal(err)
		}
		na, _ := katraca.NormalizeEmail(a)
		nb, _ := katraca.NormalizeEmail(b)
		nd, _ := katraca.NormalizeEmail(d)
		want := []struct {
			typ    email.EventType
			email  string
			limit  int
			global bool
		}{
			{email.DailyLimitReached, na, 5, false},
			{email.GlobalLimitReached, nb, 10, true},
			{email.FallbackLinkSent, nd, 10, true},
		}
		mu.Lock()
		defer mu.Unlock()
		if len(events) != len(want) {
			t.Fatalf("want %d events, got %d: %+v", len(want), len(events), events)
		}
		for i, w := range want {
			e := events[i]
			if e.Type != w.typ || e.Email != w.email || e.Limit != w.limit || e.Global != w.global || e.Purpose != email.SignIn {
				t.Errorf("event %d: want %+v, got %+v", i, w, e)
			}
		}
	})

	t.Run("limit holds with simultaneous requests", func(t *testing.T) {
		p, in, _ := setup(t)
		addr := address(t)
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.SendLink(ctx, addr, email.SignIn)
			}()
		}
		wg.Wait()
		if n := len(in.Messages); n != 3 {
			t.Fatalf("%d messages went out; the limit is 3", n)
		}
	})
}

// wrongFor returns a six-digit code other than code.
func wrongFor(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

var futureMinutes atomic.Int64

// futureMinute returns a minute centuries ahead, later than any it returned
// before, in this run or in an earlier one against the same database. The
// global sum counts every code created after the window starts, with no end:
// an earlier subtest at a later minute would leak into it. In a run, each
// call moves two minutes on; between runs, each real second moves an hour
// on.
func futureMinute() time.Time {
	now := time.Now().Unix()
	const ahead, since2026 = 200 * 365 * 24 * 3600, 1_767_225_600
	return time.Unix(now+ahead+(now-since2026)*3600+futureMinutes.Add(1)*120, 0)
}
