package wiki

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CSRFTTL is how long a rendered form stays submittable.
const CSRFTTL = 4 * time.Hour

// minCSRFKey matches config.MinCSRFKeyLen; the wiki refuses a weaker key whoever builds it.
const minCSRFKey = 32

// CSRF reasons, also the values of the rejection metric's reason label.
const (
	csrfCrossOrigin = "cross_origin"
	csrfMissing     = "missing"
	csrfInvalid     = "invalid"
	csrfExpired     = "expired"
	csrfNoSubject   = "no_subject"
)

var csrfReasons = []string{csrfCrossOrigin, csrfMissing, csrfInvalid, csrfExpired, csrfNoSubject}

// csrfError says why a form submission was refused before any API call.
type csrfError struct{ reason string }

func (e *csrfError) Error() string { return "form rejected: " + e.reason }

// CSRF signs and checks form tokens bound to the signed-in user's OIDC sub and an expiry, so they need no server state.
type CSRF struct {
	key    []byte
	now    func() time.Time
	origin *http.CrossOriginProtection
}

// NewCSRF builds the signer; key comes from wiki_csrf_key_file and must be the same on every replica.
func NewCSRF(key []byte, now func() time.Time) (*CSRF, error) {
	if len(key) < minCSRFKey {
		return nil, errors.New("csrf key is too short")
	}
	if now == nil {
		now = time.Now
	}
	return &CSRF{key: key, now: now, origin: http.NewCrossOriginProtection()}, nil
}

func (c *CSRF) mac(sub string, exp int64) string {
	m := hmac.New(sha256.New, c.key)
	_, _ = m.Write([]byte("autosre-wiki-csrf\n" + strconv.FormatInt(exp, 10) + "\n" + sub))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Token is "<unix expiry>.<mac>" for sub; empty when there is no sub to bind it to.
func (c *CSRF) Token(sub string) string {
	if sub == "" {
		return ""
	}
	exp := c.now().Add(CSRFTTL).Unix()
	return strconv.FormatInt(exp, 10) + "." + c.mac(sub, exp)
}

// Check refuses a cross-origin request, then a token that is missing, not this user's, forged or expired.
func (c *CSRF) Check(r *http.Request, sub, tok string) error {
	if c.origin.Check(r) != nil {
		return &csrfError{csrfCrossOrigin}
	}
	if sub == "" {
		return &csrfError{csrfNoSubject}
	}
	if tok == "" {
		return &csrfError{csrfMissing}
	}
	expS, mac, ok := strings.Cut(tok, ".")
	exp, err := strconv.ParseInt(expS, 10, 64)
	if !ok || err != nil || !hmac.Equal([]byte(mac), []byte(c.mac(sub, exp))) {
		return &csrfError{csrfInvalid}
	}
	if c.now().Unix() >= exp {
		return &csrfError{csrfExpired}
	}
	return nil
}

// subject reads sub from the ID token without verifying it: autosre verifies the token on the call this guards, so a
// forged sub only binds a form to an identity the API then refuses.
func subject(idToken string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	return c.Sub
}
