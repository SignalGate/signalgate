package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
)

// credentialsFields is the order `credentials show` prints the record in.
var credentialsFields = []string{"base_url", "admin_url", "tenant_id", "api_key", "collector_config"}

// credentialsShow is `admin credentials show`: it prints the credentials
// file bootstrap init wrote (SIGNALGATE_CREDENTIALS_FILE). It reads the file
// only: it loads no admin token and sends no request, and the URLs in the
// file are printed, never used. Its messages print the path through
// redact.Plain: a key or a URL set as the variable prints as <redacted>.
func credentialsShow(a *adminRun, args []string) error {
	if _, err := a.parseOffline(a.flags(), args, 0, 0); err != nil {
		return err
	}
	path := config.LoadCLI().CredentialsFile
	c, err := bootstrap.ReadCredentials(path)
	if errors.Is(err, bootstrap.ErrNoCredentials) {
		return fmt.Errorf("no credentials file at %s (%s): bootstrap init writes it for a new database only, so it was forgotten or never written here; create an API key with %s api-keys create --name NAME",
			redact.Plain(path), config.EnvCredentialsFile, cliCommand())
	}
	if err != nil {
		return err
	}
	data, err := c.Marshal()
	if err != nil {
		return err
	}
	return a.printData(bytes.TrimRight(data, "\n"), credentialsFields...)
}

// credentialsForget is `admin credentials forget`: it deletes the
// credentials file. bootstrap init writes the file only when it creates the
// first tenant, so it never comes back for this database; the API key in
// it stays valid until it is revoked. The path prints through
// redact.Plain, as in credentialsShow.
func credentialsForget(a *adminRun, args []string) error {
	if _, err := a.parseOffline(a.flags(), args, 0, 0); err != nil {
		return err
	}
	path := config.LoadCLI().CredentialsFile
	err := os.Remove(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		a.say("no credentials file at %s: nothing to forget", redact.Plain(path))
		return nil
	case err != nil:
		return redact.Error(err)
	}
	a.say("removed %s; bootstrap init writes it for a new database only, so it does not come back", redact.Plain(path))
	a.say("the API key it held stays valid until you revoke it (%s api-keys list, then api-keys revoke <id>)", cliCommand())
	return nil
}
