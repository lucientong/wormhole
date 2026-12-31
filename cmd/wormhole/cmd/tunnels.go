package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/lucientong/wormhole/pkg/client"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var (
	tunnelsCtrlPort int
	tunnelsListJSON bool
)

var ctrlHTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Flags for `wormhole tunnels create`.
var (
	tunnelsCreateLocalPort  int
	tunnelsCreateLocalHost  string
	tunnelsCreateProtocol   string
	tunnelsCreateSubdomain  string
	tunnelsCreateHostname   string
	tunnelsCreatePathPrefix string
)

// tunnelsCmd is the parent command for tunnel management.
var tunnelsCmd = &cobra.Command{
	Use:   "tunnels",
	Short: "Manage active tunnels on a running wormhole client",
	Long: `Query and manage tunnels on a running wormhole client.

The client must be started with --ctrl-port (or ctrl_port in the config file)
to expose its control API.

Examples:
  # List tunnels on the default control port
  wormhole tunnels list

  # Add a new tunnel to an already-running client, without restarting it
  wormhole tunnels create db --local 5432 --protocol tcp

  # Remove a tunnel from a running client
  wormhole tunnels delete db

  # Manage a client on a custom control port
  wormhole tunnels list --ctrl-port 7010`,
}

// tunnelsListCmd lists active tunnels.
var tunnelsListCmd = &cobra.Command{
	Use:   listOperation,
	Short: "List active tunnels on a running client",
	RunE:  runTunnelsListE,
}

// tunnelsCreateCmd registers a new tunnel on a running client, the
// imperative counterpart to editing the YAML config file and sending
// SIGHUP. Useful for scripting/ad-hoc tunnels without touching the
// client's config file at all.
var tunnelsCreateCmd = &cobra.Command{
	Use:   "create <name>",
	Short: "Add a new tunnel to a running client",
	Long: `Register a new tunnel on an already-running wormhole client, without
restarting it or touching its config file.

The tunnel is only known to the running client process — it is not
persisted, so it won't survive a client restart unless you also add it to
the client's config file.`,
	Args: cobra.ExactArgs(1),
	RunE: runTunnelsCreateE,
}

// tunnelsDeleteCmd removes an active tunnel from a running client.
var tunnelsDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Remove a tunnel from a running client",
	Args:  cobra.ExactArgs(1),
	RunE:  runTunnelsDeleteE,
}

func init() {
	tunnelsCmd.PersistentFlags().IntVar(&tunnelsCtrlPort, "ctrl-port", 7010, "Control server port of the running client")

	tunnelsCmd.PersistentFlags().BoolVar(&tunnelsListJSON, "json", false, "Output results as JSON")

	tunnelsCreateCmd.Flags().IntVarP(&tunnelsCreateLocalPort, "local", "l", 0, "Local port to expose (required)")
	tunnelsCreateCmd.Flags().StringVar(&tunnelsCreateLocalHost, "local-host", localIPv4, "Local host to forward to")
	tunnelsCreateCmd.Flags().StringVarP(&tunnelsCreateProtocol, "protocol", "P", "http", "Tunnel protocol: http, https, tcp, ws, wss, grpc")
	tunnelsCreateCmd.Flags().StringVar(&tunnelsCreateSubdomain, "subdomain", "", "Request a specific subdomain")
	tunnelsCreateCmd.Flags().StringVar(&tunnelsCreateHostname, "hostname", "", "Custom hostname for routing")
	tunnelsCreateCmd.Flags().StringVar(&tunnelsCreatePathPrefix, "path-prefix", "", "Path-based routing prefix")

	tunnelsCmd.AddCommand(tunnelsListCmd, tunnelsCreateCmd, tunnelsDeleteCmd)
}

// ctrlRequestE sends an HTTP request to the running client's control server
// with a bounded timeout and returns the response status, body, or an error.
func ctrlRequestE(method, path string, body io.Reader) (int, []byte, error) {
	return localRequest(tunnelsCtrlPort, method, path, body)
}

func localRequest(port int, method, path string, body io.Reader) (int, []byte, error) {
	if port < 1 || port > 65535 {
		return 0, nil, fmt.Errorf("invalid local API port %d", port)
	}
	u := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)

	req, err := http.NewRequestWithContext(context.Background(), method, u, body)
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := ctrlHTTPClient.Do(req) // #nosec G107 -- loopback only
	if err != nil {
		return 0, nil, fmt.Errorf("connect to local API on port %d: %w", port, err)
	}

	const limit = 8 << 20
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	_ = resp.Body.Close()
	if len(respBody) > limit {
		return 0, nil, fmt.Errorf("local API response exceeds 8 MiB")
	}
	if readErr != nil {
		return 0, nil, fmt.Errorf("read response: %w", readErr)
	}
	return resp.StatusCode, respBody, nil
}

func runTunnelsList(_ *cobra.Command, _ []string) {
	if err := runTunnelsListE(nil, nil); err != nil {
		log.Fatal().Err(err).Msg("Failed to list tunnels")
	}
}

func runTunnelsListE(_ *cobra.Command, _ []string) error {
	status, body, err := ctrlRequestE(http.MethodGet, "/tunnels", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("control server returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}

	var tunnels []client.TunnelInfo
	if err := json.Unmarshal(body, &tunnels); err != nil {
		return fmt.Errorf("parse response: %w", err)
	}

	if tunnelsListJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(tunnels)
	}

	if len(tunnels) == 0 {
		fmt.Println("No active tunnels.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tPROTOCOL\tPUBLIC URL\tLOCAL")
	for _, t := range tunnels {
		local := fmt.Sprintf("%s:%d", t.LocalHost, t.LocalPort)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.Name, t.Protocol, t.PublicURL, local)
	}
	return w.Flush()
}

func runTunnelsCreate(_ *cobra.Command, args []string) {
	if err := runTunnelsCreateE(nil, args); err != nil {
		log.Fatal().Err(err).Msg("Failed to create tunnel")
	}
}

func runTunnelsCreateE(_ *cobra.Command, args []string) error {
	name := args[0]
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("tunnel name must not be empty")
	}
	if tunnelsCreateLocalPort < 1 || tunnelsCreateLocalPort > 65535 {
		return fmt.Errorf("--local must be in 1-65535, got %d", tunnelsCreateLocalPort)
	}
	if err := client.ValidateProtocolString(tunnelsCreateProtocol); err != nil {
		return err
	}

	reqBody := map[string]any{
		"name":        name,
		"local_port":  tunnelsCreateLocalPort,
		"local_host":  tunnelsCreateLocalHost,
		"protocol":    tunnelsCreateProtocol,
		"subdomain":   tunnelsCreateSubdomain,
		"hostname":    tunnelsCreateHostname,
		"path_prefix": tunnelsCreatePathPrefix,
	}
	data, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}

	status, body, err := ctrlRequestE(http.MethodPost, "/tunnels", bytes.NewReader(data))
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("failed to create tunnel (HTTP %d): %s", status, strings.TrimSpace(string(body)))
	}

	var info client.TunnelInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return fmt.Errorf("parse response: %w", err)
	}
	if tunnelsListJSON {
		return json.NewEncoder(os.Stdout).Encode(info)
	}
	fmt.Printf("Tunnel %q created: %s → %s:%d\n", info.Name, info.PublicURL, info.LocalHost, info.LocalPort)
	return nil
}

func runTunnelsDelete(_ *cobra.Command, args []string) {
	if err := runTunnelsDeleteE(nil, args); err != nil {
		log.Fatal().Err(err).Msg("Failed to delete tunnel")
	}
}

func runTunnelsDeleteE(_ *cobra.Command, args []string) error {
	name := args[0]
	status, body, err := ctrlRequestE(http.MethodDelete, "/tunnels/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("failed to delete tunnel (HTTP %d): %s", status, strings.TrimSpace(string(body)))
	}
	if tunnelsListJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"deleted": name})
	}
	fmt.Printf("Tunnel %q deleted.\n", name)
	return nil
}
