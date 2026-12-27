package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunTokenGenerate_SuccessAndRoundTrip(t *testing.T) {
	origSecret, origTeam, origRole, origTTL := tokenGenSecret, tokenGenTeam, tokenGenRole, tokenGenTTL
	t.Cleanup(func() {
		tokenGenSecret, tokenGenTeam, tokenGenRole, tokenGenTTL = origSecret, origTeam, origRole, origTTL
	})

	secret := "super-secret-signing-key-12345"
	tokenGenSecret = secret
	tokenGenTeam = "backend"
	tokenGenRole = "admin"
	tokenGenTTL = 2 * time.Hour

	var out bytes.Buffer
	tokenGenerateCmd.SetOut(&out)
	t.Cleanup(func() { tokenGenerateCmd.SetOut(nil) })

	require.NoError(t, runTokenGenerate(tokenGenerateCmd, nil))
	tok := strings.TrimSpace(out.String())
	require.NotEmpty(t, tok)

	a, err := auth.New(auth.Config{Secret: []byte(secret)})
	require.NoError(t, err)
	defer func() { _ = a.Close() }()

	claims, err := a.ValidateToken(tok)
	require.NoError(t, err)
	assert.Equal(t, "backend", claims.TeamName)
	assert.Equal(t, auth.RoleAdmin, claims.Role)
}

func TestRunTokenGenerate_EnvSecretFallback(t *testing.T) {
	origSecret, origTeam, origRole, origTTL := tokenGenSecret, tokenGenTeam, tokenGenRole, tokenGenTTL
	t.Cleanup(func() {
		tokenGenSecret, tokenGenTeam, tokenGenRole, tokenGenTTL = origSecret, origTeam, origRole, origTTL
	})

	t.Setenv("WORMHOLE_AUTH_SECRET", "env-secret-signing-key-12345")
	tokenGenSecret = ""
	tokenGenTeam = "ops"
	tokenGenRole = "viewer"
	tokenGenTTL = time.Hour

	var out bytes.Buffer
	tokenGenerateCmd.SetOut(&out)
	t.Cleanup(func() { tokenGenerateCmd.SetOut(nil) })

	require.NoError(t, runTokenGenerate(tokenGenerateCmd, nil))
	assert.NotEmpty(t, strings.TrimSpace(out.String()))
}

func TestRunTokenGenerate_ValidationErrors(t *testing.T) {
	origSecret, origTeam, origRole, origTTL := tokenGenSecret, tokenGenTeam, tokenGenRole, tokenGenTTL
	t.Cleanup(func() {
		tokenGenSecret, tokenGenTeam, tokenGenRole, tokenGenTTL = origSecret, origTeam, origRole, origTTL
	})

	t.Setenv("WORMHOLE_AUTH_SECRET", "")
	tokenGenSecret = "short"
	tokenGenTeam = "ops"
	tokenGenRole = "member"
	tokenGenTTL = time.Hour
	assert.Error(t, runTokenGenerate(tokenGenerateCmd, nil))

	tokenGenSecret = "super-secret-signing-key-12345"
	tokenGenTeam = ""
	assert.Error(t, runTokenGenerate(tokenGenerateCmd, nil))

	tokenGenTeam = "ops"
	tokenGenRole = "superuser"
	assert.Error(t, runTokenGenerate(tokenGenerateCmd, nil))

	tokenGenRole = "member"
	tokenGenTTL = 0
	assert.Error(t, runTokenGenerate(tokenGenerateCmd, nil))
}

func TestFormatLoginBox_AlignedBorders(t *testing.T) {
	box := formatLoginBox([]string{
		"Open the following URL in your browser:",
		"",
		"https://auth.example.com/device?user_code=ABCD-EFGH-1234-5678-VERY-LONG-URL",
		"",
		"Expires in 900 seconds.",
	})
	lines := strings.Split(strings.TrimSuffix(box, "\n"), "\n")
	require.GreaterOrEqual(t, len(lines), 4)
	expectedWidth := len([]rune(lines[0]))
	for _, line := range lines {
		assert.Equal(t, expectedWidth, len([]rune(line)), "line misaligned: %q", line)
	}
}
