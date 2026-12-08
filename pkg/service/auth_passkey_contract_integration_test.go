//go:build integration

package service_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
	"thesada.app/app/pkg/webauthntest"
)

// passkeyAccount seeds a tenant and a password user with one enrolled key.
func passkeyAccount(t *testing.T, env *servicetest.Env, tenant, email string) (*service.User, *webauthntest.Authenticator) {
	t.Helper()
	env.SeedTenant(t, tenant)
	u := mustCreateUser(t, env.Services.Auth, tenant, email)
	if err := env.Services.Auth.SetPassword(tenant, u.ID, "correct-horse"); err != nil {
		t.Fatal(err)
	}
	return u, enrollPasskey(t, env.Services.Auth, tenant, u, "key")
}

// challengeFor opens a password second-factor challenge for u.
func challengeFor(t *testing.T, auth *service.AuthService, u *service.User) string {
	t.Helper()
	c, _, err := auth.BeginTOTPLogin(u.TenantID, u.ID, "password")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Two assertions carrying one counter, finished at once, open exactly one session.
func TestPasskeyContract_ParallelAssertionsOneWinner(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, key := passkeyAccount(t, env, "pkc-par", "par@a.test")
	c1, c2 := challengeFor(t, auth, u), challengeFor(t, auth, u)
	o1, err := auth.BeginPasskeyLoginAny(c1)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := auth.BeginPasskeyLoginAny(c2)
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := key.Login(o1)
	key.Counter-- // the second assertion repeats the first one's counter
	r2, _ := key.Login(o2)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, pair := range [][2]any{{c1, r1}, {c2, r2}} {
		wg.Add(1)
		go func(i int, c string, r []byte) {
			defer wg.Done()
			_, _, errs[i] = auth.FinishPasskeyLoginAny(c, r)
		}(i, pair[0].(string), pair[1].([]byte))
	}
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, service.ErrBadCredentials):
			t.Fatalf("losing assertion = %v, want ErrBadCredentials", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d assertions passed with one counter, want exactly 1 (%v)", wins, errs)
	}
}

// A key without a counter always sends 0. Zero after zero passes.
func TestPasskeyContract_ZeroCounterPasses(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, key := passkeyAccount(t, env, "pkc-zero", "zero@a.test")
	key.StaticCounter = true
	key.Counter = 0
	for i := 0; i < 2; i++ {
		if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); err != nil {
			t.Fatalf("login %d with counter 0: %v", i+1, err)
		}
	}
}

// Five refused assertions delete the challenge, like five wrong codes.
func TestPasskeyContract_FiveRefusedAssertionsEndTheChallenge(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, _ := passkeyAccount(t, env, "pkc-five", "five@a.test")
	stranger, err := webauthntest.New(servicetest.PasskeyRPID, servicetest.PasskeyOrigin)
	if err != nil {
		t.Fatal(err)
	}
	c := challengeFor(t, auth, u)
	for i := 0; i < 5; i++ {
		if _, _, err := passkeyLogin(t, auth, stranger, c); !errors.Is(err, service.ErrBadCredentials) {
			t.Fatalf("refused assertion %d = %v, want ErrBadCredentials", i+1, err)
		}
	}
	if _, err := auth.BeginPasskeyLoginAny(c); !errors.Is(err, service.ErrExpired) {
		t.Fatalf("challenge after five refusals = %v, want ErrExpired", err)
	}
}

// User B's key answering user A's challenge is refused by the app, not only the library.
func TestPasskeyContract_OtherUsersKeyIsRefused(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	a, _ := passkeyAccount(t, env, "pkc-ab", "a@ab.test")
	b := mustCreateUser(t, auth, "pkc-ab", "b@ab.test")
	keyB := enrollPasskey(t, auth, "pkc-ab", b, "b key")
	if got, _, err := passkeyLogin(t, auth, keyB, challengeFor(t, auth, a)); !errors.Is(err, service.ErrBadCredentials) {
		t.Fatalf("B's key on A's challenge = %v %v, want ErrBadCredentials", got, err)
	}
}

// An assertion from another origin, or signed for another RP ID, is refused.
func TestPasskeyContract_WrongOriginOrRPIDRefused(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, key := passkeyAccount(t, env, "pkc-rp", "rp@a.test")
	cases := []struct {
		name string
		set  func()
	}{
		{"origin", func() { key.Origin = "https://evil.test" }},
		{"rp id", func() { key.ForceRPID = "evil.test" }},
		{"cross origin", func() { key.CrossOrigin = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key.Origin, key.ForceRPID, key.CrossOrigin = servicetest.PasskeyOrigin, "", false
			tc.set()
			if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); !errors.Is(err, service.ErrBadCredentials) {
				t.Fatalf("%s = %v, want ErrBadCredentials", tc.name, err)
			}
		})
	}
	key.Origin, key.ForceRPID, key.CrossOrigin = servicetest.PasskeyOrigin, "", false
	if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); err != nil {
		t.Fatalf("control: the right origin and RP ID pass: %v", err)
	}
}

// A userHandle that names another user is refused, the user's own passes.
func TestPasskeyContract_UserHandleMustMatch(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, key := passkeyAccount(t, env, "pkc-uh", "uh@a.test")
	other := mustCreateUser(t, auth, "pkc-uh", "other@a.test")
	key.UserHandle = other.ID[:]
	if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); !errors.Is(err, service.ErrBadCredentials) {
		t.Fatalf("foreign userHandle = %v, want ErrBadCredentials", err)
	}
	key.UserHandle = u.ID[:]
	if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); err != nil {
		t.Fatalf("own userHandle: %v", err)
	}
}

// A ceremony is taken only by its own kind and user. A missing one is
// ErrNoCeremony, an expired one ErrExpired.
func TestPasskeyContract_CeremonyPinnedToKindAndUser(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, key := passkeyAccount(t, env, "pkc-pin", "pin@a.test")
	other := mustCreateUser(t, auth, "pkc-pin", "other@pin.test")
	ctx := context.Background()

	opts, token, _, err := auth.BeginPasskeyRegistration("pkc-pin", u)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := webauthntest.New(servicetest.PasskeyRPID, servicetest.PasskeyOrigin)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := fresh.Register(opts)
	if err := auth.FinishPasskeyRegistration("pkc-pin", other, token, "x", resp); !errors.Is(err, service.ErrNoCeremony) {
		t.Fatalf("another user's register ceremony = %v, want ErrNoCeremony", err)
	}

	c := challengeFor(t, auth, u)
	if _, err := auth.BeginPasskeyLoginAny(c); err != nil {
		t.Fatal(err)
	}
	if err := auth.FinishPasskeyRegistration("pkc-pin", u, c, "x", resp); !errors.Is(err, service.ErrNoCeremony) {
		t.Fatalf("a login ceremony taken as register = %v, want ErrNoCeremony", err)
	}

	// A finish with no begin keeps the challenge for another try.
	c2 := challengeFor(t, auth, u)
	lopts, err := auth.BeginPasskeyLoginAny(c2)
	if err != nil {
		t.Fatal(err)
	}
	assertion, _ := key.Login(lopts)
	if _, _, err := auth.FinishPasskeyLoginAny(c2, assertion); err != nil {
		t.Fatal(err)
	}
	c3 := challengeFor(t, auth, u)
	if _, _, err := auth.FinishPasskeyLoginAny(c3, assertion); !errors.Is(err, service.ErrNoCeremony) {
		t.Fatalf("finish without a begin = %v, want ErrNoCeremony", err)
	}
	if _, _, err := passkeyLogin(t, auth, key, c3); err != nil {
		t.Fatalf("the challenge survives a finish without a ceremony: %v", err)
	}

	// An expired ceremony stays ErrExpired.
	c4 := challengeFor(t, auth, u)
	lopts, err = auth.BeginPasskeyLoginAny(c4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Super.Exec(ctx, `UPDATE passkey_ceremonies SET expires_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	assertion, _ = key.Login(lopts)
	if _, _, err := auth.FinishPasskeyLoginAny(c4, assertion); !errors.Is(err, service.ErrExpired) {
		t.Fatalf("expired ceremony = %v, want ErrExpired", err)
	}
}

// HasPasskeys answers ErrNotFound for a user the tenant cannot see and
// propagates a lookup error, so SecondFactors never reads a failure as "no keys".
func TestPasskeyContract_HasPasskeysErrors(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, _ := passkeyAccount(t, env, "pkc-has", "has@a.test")
	env.SeedTenant(t, "pkc-has-b")
	if _, err := auth.HasPasskeys("pkc-has-b", u.ID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("HasPasskeys from another tenant = %v, want ErrNotFound", err)
	}
	if _, err := env.Super.Exec(context.Background(), `ALTER TABLE user_passkeys RENAME TO user_passkeys_gone`); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.HasPasskeys("pkc-has", u.ID); err == nil {
		t.Fatal("HasPasskeys hid a lookup error")
	}
	if _, _, err := auth.SecondFactors("pkc-has", u.ID); err == nil {
		t.Fatal("SecondFactors hid a passkey lookup error")
	}
}

// A replayed counter logs what the key sent and what the server stored.
func TestPasskeyContract_CounterReplayLogsGotAndStored(t *testing.T) {
	var buf syncBuf
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, key := passkeyAccount(t, env, "pkc-log", "log@a.test")
	key.Counter = 7
	if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); err != nil {
		t.Fatal(err) // stores 8
	}
	key.Counter = 4 // the next assertion sends 5
	if _, _, err := passkeyLogin(t, auth, key, challengeFor(t, auth, u)); !errors.Is(err, service.ErrBadCredentials) {
		t.Fatalf("replay = %v", err)
	}
	line := ""
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "auth.passkey.counter_replayed") {
			line = l
		}
	}
	if !strings.Contains(line, "got=5") || !strings.Contains(line, "stored=8") {
		t.Fatalf("counter_replayed line = %q, want got=5 stored=8", line)
	}
}

// The prune drops expired ceremonies and challenges and keeps live ones.
func TestPasskeyContract_PruneExpiredChallenges(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, _ := passkeyAccount(t, env, "pkc-prune", "prune@a.test")
	ctx := context.Background()
	live := challengeFor(t, auth, u)
	if _, err := auth.BeginPasskeyLoginAny(live); err != nil {
		t.Fatal(err)
	}
	old := challengeFor(t, auth, u)
	if _, err := auth.BeginPasskeyLoginAny(old); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := auth.BeginPasskeyRegistration("pkc-prune", u); err != nil {
		t.Fatal(err)
	}
	// Age everything but the live challenge and its ceremony.
	for _, q := range []string{
		`UPDATE totp_challenges SET expires_at = now() - interval '1 minute' WHERE token_hash <> sha256($1::bytea)`,
		`UPDATE passkey_ceremonies SET expires_at = now() - interval '1 minute' WHERE token_hash <> sha256($1::bytea)`,
	} {
		if _, err := env.Super.Exec(ctx, q, []byte(live)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := auth.PruneSecondFactorChallenges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("pruned %d rows, want 3 (one challenge, two ceremonies)", n)
	}
	var challenges, ceremonies int
	if err := env.Super.QueryRow(ctx, `SELECT (SELECT count(*) FROM totp_challenges), (SELECT count(*) FROM passkey_ceremonies)`).Scan(&challenges, &ceremonies); err != nil {
		t.Fatal(err)
	}
	if challenges != 1 || ceremonies != 1 {
		t.Fatalf("left %d challenges, %d ceremonies, want 1 and 1", challenges, ceremonies)
	}

	ctxStop, cancel := context.WithCancel(ctx)
	done := auth.StartChallengePruner(ctxStop, time.Hour)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pruner did not stop on cancel")
	}
}

// thesada_app holds no UPDATE grant of its own on user_passkeys (the counter
// update runs as admin), and the ceremony and challenge tables carry their
// user and expiry indexes.
func TestPasskeyContract_GrantsAndIndexes(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	var direct []string
	if err := env.Super.QueryRow(ctx, `
		SELECT coalesce(array_agg(a.privilege_type ORDER BY a.privilege_type), '{}')
		  FROM pg_class c, aclexplode(c.relacl) a
		 WHERE c.oid = 'user_passkeys'::regclass AND a.grantee = 'thesada_app'::regrole`).Scan(&direct); err != nil {
		t.Fatal(err)
	}
	for _, p := range direct {
		if p == "UPDATE" {
			t.Fatalf("thesada_app holds UPDATE on user_passkeys: %v", direct)
		}
	}
	if len(direct) == 0 {
		t.Fatal("thesada_app holds no grant on user_passkeys at all, the check read nothing")
	}
	for _, want := range []struct{ table, column string }{
		{"passkey_ceremonies", "user_id"},
		{"passkey_ceremonies", "expires_at"},
		{"totp_challenges", "expires_at"},
		{"totp_challenges", "user_id"},
	} {
		var n int
		if err := env.Super.QueryRow(ctx, `
			SELECT count(*) FROM pg_index i
			  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
			 WHERE i.indrelid = $1::regclass AND a.attname = $2`, want.table, want.column).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Errorf("no index leads with %s.%s", want.table, want.column)
		}
	}
}

// The super-admin reset clears TOTP, every key and open challenges, and only for that user.
func TestPasskeyContract_ClearSecondFactors(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	auth := env.Services.Auth
	u, _ := passkeyAccount(t, env, "pkc-clear", "clear@a.test")
	keep, _ := passkeyAccount(t, env, "pkc-clear-b", "keep@b.test")
	if err := auth.SetTOTPSecret("pkc-clear", u.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	c := challengeFor(t, auth, u)
	if _, err := auth.BeginPasskeyLoginAny(c); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ClearSecondFactors("pkc-clear-b", u.ID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("clear through another tenant = %v, want ErrNotFound", err)
	}
	got, err := auth.ClearSecondFactors("pkc-clear", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.TOTP || got.Passkeys != 1 {
		t.Fatalf("cleared %+v, want TOTP and one key", got)
	}
	if secret, keys, err := auth.SecondFactors("pkc-clear", u.ID); err != nil || secret != "" || keys {
		t.Fatalf("after clear secret=%q keys=%v err=%v", secret, keys, err)
	}
	if _, err := auth.BeginPasskeyLoginAny(c); !errors.Is(err, service.ErrExpired) {
		t.Fatalf("open challenge after clear = %v, want ErrExpired", err)
	}
	if has, err := auth.HasPasskeys("pkc-clear-b", keep.ID); err != nil || !has {
		t.Fatalf("another user's key went too: has=%v err=%v", has, err)
	}
}

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
