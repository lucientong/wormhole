package cmd

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInspectRecords(t *testing.T) {
	const id = "abcdef0123456789"
	var out bytes.Buffer
	withCtrlServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/inspector/records/" + id + "/replay":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"status":201}`))
		case "/api/inspector/records/" + id:
			http.Redirect(w, r, "/unexpected", http.StatusFound)
		default:
			_, _ = w.Write([]byte("[]"))
		}
	})
	require.NoError(t, inspectRecords(&out, tunnelsCtrlPort, "replay", []string{id}))
	require.JSONEq(t, `{"success":true,"status":201}`, out.String())
	out.Reset()
	require.ErrorContains(t, inspectRecords(&out, tunnelsCtrlPort, "get", []string{id}), "302")
	require.ErrorContains(t, inspectRecords(&out, tunnelsCtrlPort, "get", []string{"../../clear"}), "invalid")
	require.Empty(t, out.String())
}

func TestTunnelMutationJSON(t *testing.T) {
	before := tunnelsListJSON
	t.Cleanup(func() { tunnelsListJSON = before })
	tunnelsListJSON = true
	withCtrlServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	data := captureStdout(t, func() { require.NoError(t, runTunnelsDeleteE(nil, []string{"hook"})) })
	require.JSONEq(t, `{"deleted":"hook"}`, data)
}
