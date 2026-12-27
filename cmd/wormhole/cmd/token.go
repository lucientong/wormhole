package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lucientong/wormhole/pkg/auth"
	"github.com/spf13/cobra"
)

var (
	tokenGenSecret string
	tokenGenTeam   string
	tokenGenRole   string
	tokenGenTTL    time.Duration
)

// tokenCmd is the parent command for offline token utilities.
var tokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Manage Wormhole authentication tokens",
	Long:  `Utilities for generating signed Wormhole authentication tokens offline.`,
}

// tokenGenerateCmd mints an HMAC-signed team token locally without calling the Admin API.
var tokenGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate an HMAC-signed team token offline",
	Long: `Generate an HMAC-signed team token locally using the server's auth secret,
without needing to reach the Admin API.

The secret can be supplied via --secret or the WORMHOLE_AUTH_SECRET environment variable.

Examples:
  # Generate a 24h member token for team "backend"
  wormhole token generate --secret my-secret-key-at-least-16 --team backend

  # Generate a 7-day admin token using WORMHOLE_AUTH_SECRET
  export WORMHOLE_AUTH_SECRET="my-secret-key-at-least-16"
  wormhole token generate --team ops --role admin --ttl 168h`,
	RunE: runTokenGenerate,
}

func init() {
	tokenGenerateCmd.Flags().StringVar(&tokenGenSecret, "secret", "", "HMAC signing secret, min 16 bytes (env: WORMHOLE_AUTH_SECRET)")
	tokenGenerateCmd.Flags().StringVar(&tokenGenTeam, "team", "", "Team name to embed in the token (required)")
	tokenGenerateCmd.Flags().StringVar(&tokenGenRole, "role", string(auth.RoleMember), "Token role: admin, member, or viewer")
	tokenGenerateCmd.Flags().DurationVar(&tokenGenTTL, "ttl", 24*time.Hour, "Token lifetime (e.g. 24h, 168h)")
	tokenCmd.AddCommand(tokenGenerateCmd)
}

func runTokenGenerate(cmd *cobra.Command, _ []string) error {
	secret := tokenGenSecret
	if secret == "" {
		secret = os.Getenv("WORMHOLE_AUTH_SECRET")
	}
	if len(secret) < 16 {
		return fmt.Errorf("secret must be at least 16 bytes (pass --secret or set WORMHOLE_AUTH_SECRET)")
	}
	if strings.TrimSpace(tokenGenTeam) == "" {
		return fmt.Errorf("--team is required")
	}
	if tokenGenTTL <= 0 {
		return fmt.Errorf("--ttl must be positive, got %s", tokenGenTTL)
	}

	var role auth.Role
	switch strings.ToLower(strings.TrimSpace(tokenGenRole)) {
	case string(auth.RoleAdmin):
		role = auth.RoleAdmin
	case string(auth.RoleMember):
		role = auth.RoleMember
	case string(auth.RoleViewer):
		role = auth.RoleViewer
	default:
		return fmt.Errorf("invalid --role %q: must be one of admin, member, viewer", tokenGenRole)
	}

	a, err := auth.New(auth.Config{
		Secret:      []byte(secret),
		TokenExpiry: tokenGenTTL,
	})
	if err != nil {
		return fmt.Errorf("initialize token signer: %w", err)
	}
	defer func() { _ = a.Close() }()

	tok, err := a.GenerateTeamToken(tokenGenTeam, role)
	if err != nil {
		return fmt.Errorf("generate token: %w", err)
	}

	cmd.Println(tok)
	return nil
}
