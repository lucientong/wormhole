package cmd

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"
)

const listOperation = "list"

func init() {
	inspect := &cobra.Command{Use: "inspect", Short: "Read or replay local Inspector records as JSON"}
	var port int
	inspect.PersistentFlags().IntVar(&port, "port", 4040, "Local Inspector port")
	inspect.PersistentFlags().Bool("json", true, "Output JSON (the only supported format)")
	for _, op := range []string{listOperation, "get", "replay"} {
		use, args := op, cobra.NoArgs
		if op != listOperation {
			use += " <id>"
			args = cobra.ExactArgs(1)
		}
		inspect.AddCommand(&cobra.Command{Use: use, Short: op + " local Inspector records", Args: args, RunE: func(cmd *cobra.Command, ids []string) error {
			return inspectRecords(cmd.OutOrStdout(), port, op, ids)
		}})
	}
	rootCmd.AddCommand(inspect)
}

func inspectRecords(out io.Writer, port int, op string, ids []string) error {
	path := "/api/inspector/records"
	method := http.MethodGet
	if len(ids) > 0 {
		if _, err := hex.DecodeString(ids[0]); err != nil || len(ids[0]) != 16 {
			return fmt.Errorf("invalid Inspector record ID")
		}
		path += "/" + ids[0]
	}
	if op == "replay" {
		method = http.MethodPost
		path += "/replay"
	}
	code, data, err := localRequest(port, method, path, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("inspector %s failed (HTTP %d)", op, code)
	}
	if !json.Valid(data) {
		return fmt.Errorf("invalid Inspector response")
	}
	return json.NewEncoder(out).Encode(json.RawMessage(data))
}
