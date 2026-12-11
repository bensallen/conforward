// Package ipmibmc implements a mock IPMI v2.0 (RMCP+/lanplus) BMC with a
// Serial-over-LAN console, built on go-ipmi's reference server.
package ipmibmc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/bougou/go-ipmi/pkg/bmc"
	"github.com/bougou/go-ipmi/pkg/clock"
	"github.com/bougou/go-ipmi/pkg/hal"
	"github.com/bougou/go-ipmi/pkg/hal/mock"
	"github.com/bougou/go-ipmi/pkg/server"
	"github.com/bougou/go-ipmi/pkg/transport/udp"
	"github.com/bougou/go-ipmi/pkg/types"

	"github.com/bensallen/conforward/pkg/mock/console"
)

// User is a BMC account.
type User struct {
	Name     string
	Password string
}

// Config configures a Server.
type Config struct {
	// Console is the host serial console exposed via SOL. Required.
	Console *console.Console
	// Users are BMC accounts with administrator privilege. Defaults to
	// ADMIN/ADMIN when empty.
	Users []User
	// CipherSuites advertised and accepted. Defaults to go-ipmi's 3 and 17.
	CipherSuites []uint8
	// Trace logs SOL packets to stderr.
	Trace bool
}

// Server is a mock IPMI BMC.
type Server struct {
	bmc  *bmc.BMC
	srv  *server.Server
	conn *net.UDPConn

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// consoleHAL adapts console.Console to hal.ConsoleHAL.
type consoleHAL struct{ c *console.Console }

func (h consoleHAL) Open(context.Context) (hal.ConsoleConn, error) {
	return h.c.Attach()
}

// SupportedCipherSuite reports whether the mock can serve cipher suite id.
func SupportedCipherSuite(id uint8) bool {
	return bmc.SupportedCipherSuite(types.CipherSuiteID(id))
}

// New builds a Server listening on the UDP address addr (e.g. "127.0.0.1:0").
func New(addr string, cfg Config) (*Server, error) {
	if cfg.Console == nil {
		return nil, errors.New("ipmibmc: Console is required")
	}
	users := cfg.Users
	if len(users) == 0 {
		users = []User{{Name: "ADMIN", Password: "ADMIN"}}
	}
	if len(users) > 62 {
		return nil, fmt.Errorf("ipmibmc: at most 62 users, got %d", len(users))
	}
	var suites []types.CipherSuiteID
	for _, id := range cfg.CipherSuites {
		if !SupportedCipherSuite(id) {
			return nil, fmt.Errorf("ipmibmc: unsupported cipher suite %d", id)
		}
		suites = append(suites, types.CipherSuiteID(id))
	}

	h := mock.New()
	h.SetConsole(consoleHAL{cfg.Console})
	b := bmc.New(bmc.DeviceInfo{IPMIVersion: 0x20, ManufacturerID: 0xc2c2}, [16]byte{}, h,
		bmc.WithClock(clock.Real), bmc.WithCipherSuites(suites))
	for i, u := range users {
		usr, err := b.Users.Add(uint8(i+2), u.Name)
		if err != nil {
			return nil, fmt.Errorf("ipmibmc: add user %q: %w", u.Name, err)
		}
		usr.SetPassword([]byte(u.Password))
		usr.Enabled = true
		usr.ChannelAccess[1] = bmc.UserChannelAccess{MaxPrivilege: bmc.PrivilegeLevelAdministrator, Enabled: true}
	}

	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("ipmibmc: %w", err)
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, fmt.Errorf("ipmibmc: %w", err)
	}
	var opts []server.ServerOption
	if cfg.Trace {
		opts = append(opts, server.WithSOLDebug())
	}
	return &Server{bmc: b, conn: pc, srv: server.NewServer(b, udp.Wrap(pc), opts...)}, nil
}

// Addr returns the bound UDP address.
func (s *Server) Addr() *net.UDPAddr { return s.conn.LocalAddr().(*net.UDPAddr) }

// Start serves in the background until Close.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.done = make(chan struct{})
	go func() {
		defer close(s.done)
		_ = s.srv.Serve(ctx)
	}()
}

// SOLActive reports whether a SOL payload is currently activated.
func (s *Server) SOLActive() bool {
	return s.bmc.SOL.ActiveSessionID(1) != 0
}

// DeactivateSOL forcibly deactivates the active SOL payload, as another
// user's "sol deactivate" would.
func (s *Server) DeactivateSOL() {
	if id := s.bmc.SOL.ActiveSessionID(1); id != 0 {
		s.bmc.SOL.DeactivateBySession(id)
	}
}

// Close stops the server.
func (s *Server) Close() error {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	err := s.srv.Close()
	if cancel != nil {
		cancel()
		<-done
	}
	return err
}
