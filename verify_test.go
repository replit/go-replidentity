package replidentity

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/replit/go-replidentity/protos/external/goval/api"
)

func pasetoWithBody(body []byte) string {
	return "v2.public." + base64.RawURLEncoding.EncodeToString(body) + ".Zm9v"
}

func TestDebugTokenAsStringShortBody(t *testing.T) {
	tests := []struct {
		name  string
		token string
	}{
		{"short body", "v2.public.AAAA.Zm9v"},
		{"empty body", "v2.public..Zm9v"},
		{"63 byte body", pasetoWithBody(make([]byte, 63))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out string
			require.NotPanics(t, func() { out = DebugTokenAsString(tc.token) })
			require.Contains(t, out, "token decode error")
			require.Contains(t, out, "too short")
		})
	}
}

func TestDecodeUnsafePASETOShortBody(t *testing.T) {
	var err error
	require.NotPanics(t, func() { _, err = decodeUnsafePASETO(pasetoWithBody(make([]byte, 63))) })
	require.Error(t, err)
}

func TestDecodeUnsafePASETOMinimumBody(t *testing.T) {
	identity, err := proto.Marshal(&api.GovalReplIdentity{Slug: "slug"})
	require.NoError(t, err)
	inner := base64.StdEncoding.EncodeToString(identity)
	// 64 trailing bytes stand in for the signature, which is not checked here.
	token := pasetoWithBody(append([]byte(inner), make([]byte, 64)...))

	got, err := decodeUnsafePASETO(token)
	require.NoError(t, err)
	require.Equal(t, identity, got)

	require.NotContains(t, DebugTokenAsString(token), "token decode error")

	// An empty inner payload at exactly 64 bytes is valid input, not a panic.
	_, err = decodeUnsafePASETO(pasetoWithBody(make([]byte, 64)))
	require.NoError(t, err)
}
