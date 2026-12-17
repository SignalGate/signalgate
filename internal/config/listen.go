package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/SignalGate/signalgate/internal/cli/redact"
)

// checkListenAddr refuses an address that is not host:port with a numeric
// port, and, when loopbackOnly, one that is not loopback: an empty host or a
// wildcard (0.0.0.0, ::) binds every interface, and a host name other than
// localhost may resolve anywhere. example names a good address and why
// says what makes loopback necessary.
func checkListenAddr(key, addr, example string, loopbackOnly bool, why string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s must be host:port such as %s (got %s)", key, example, redact.Quote(addr))
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || strconv.FormatUint(n, 10) != port {
		return fmt.Errorf("%s must end in a port number 0 to 65535 (got %s)", key, redact.Quote(addr))
	}
	if loopbackOnly && !Loopback(host) {
		return fmt.Errorf("%s must be a loopback address such as %s %s (got %s)", key, example, why, redact.Quote(addr))
	}
	return nil
}

// checkAdminAddr is checkListenAddr for a superuser listener (serve's
// admin plane, and the ops listener of serve and worker): loopback unless
// SIGNALGATE_ADMIN_ALLOW_REMOTE=true, and loopback in dev mode whatever that
// flag says.
func checkAdminAddr(key, addr, example string, common Common) error {
	switch {
	case common.Dev():
		return checkListenAddr(key, addr, example, true, "with SIGNALGATE_ENV=dev, even with "+EnvAdminAllowRemote+"=true")
	case !common.AdminAllowRemote:
		return checkListenAddr(key, addr, example, true, "unless "+EnvAdminAllowRemote+"=true")
	}
	return checkListenAddr(key, addr, example, false, "")
}

// Loopback reports whether a listener host binds loopback only: localhost
// or a loopback IP literal (127.0.0.0/8, ::1). An empty host and the
// wildcards are not loopback.
func Loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback()
}
