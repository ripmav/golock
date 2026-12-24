package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ripmav/golock/internal/cli"
)

// TestProxySchemesListsTransformSchemes: `proxy schemes` lists the
// built-in transform schemes (E11S3). Transform selection is
// schema-driven; the command only surfaces the registry.
func TestProxySchemesListsTransformSchemes(t *testing.T) {
	t.Parallel()
	var outBuf, errBuf bytes.Buffer
	reg := cli.NewRegistry()
	reg.Register(NewProxyCommand(&outBuf, &errBuf))
	code := cli.New(reg).Run([]string{"proxy", "schemes"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errBuf.String())
	}
	out := outBuf.String()
	for _, want := range []string{"hmac-sha256", "hmac-sha512", "http-basic", "SCHEME"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}
