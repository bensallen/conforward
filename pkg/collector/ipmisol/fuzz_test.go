package ipmisol

import (
	"testing"

	"github.com/bougou/go-ipmi/pkg/command/app"
	"github.com/bougou/go-ipmi/pkg/command/transport"
	"github.com/bougou/go-ipmi/pkg/protocol"
	"github.com/bougou/go-ipmi/pkg/rmcpplus"
	"github.com/bougou/go-ipmi/pkg/types"
)

// unpacker is a go-ipmi type decoded from BMC data.
type unpacker interface{ Unpack([]byte) error }

// FuzzGoIPMIUnpack feeds untrusted bytes to the go-ipmi decoders a lanplus
// SOL session runs on datagrams from the BMC, or anyone able to spoof it.
// They must reject bad input with an error, never panic.
func FuzzGoIPMIUnpack(f *testing.F) {
	decoders := []func() unpacker{
		func() unpacker { return &types.Rmcp{} },
		func() unpacker { return &types.IPMIResponse{} },
		func() unpacker { return &types.SOLPayloadPacket{} },
		func() unpacker { return &rmcpplus.OpenSessionResponse{} },
		func() unpacker { return &rmcpplus.RAKPMessage2{AuthAlg: types.AuthAlg_HMAC_SHA1} },
		func() unpacker { return &rmcpplus.RAKPMessage2{AuthAlg: types.AuthAlg_HMAC_SHA256} },
		func() unpacker { return &rmcpplus.RAKPMessage4{AuthAlg: types.AuthAlg_HMAC_SHA1} },
		func() unpacker { return &rmcpplus.RAKPMessage4{AuthAlg: types.AuthAlg_HMAC_SHA256} },
		func() unpacker { return &app.GetChannelAuthenticationCapabilitiesResponse{} },
		func() unpacker { return &app.GetChannelCipherSuitesResponse{} },
		func() unpacker { return &app.SetSessionPrivilegeLevelResponse{} },
		func() unpacker { return &app.CloseSessionResponse{} },
		func() unpacker { return &app.GetSessionInfoResponse{} },
		func() unpacker { return &transport.ActivatePayloadResponse{} },
		func() unpacker { return &transport.DeactivatePayloadResponse{} },
	}
	for i := range decoders {
		for _, s := range [][]byte{
			nil,
			{0x06, 0x00, 0xff, 0x07, 0x06, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			{0x06, 0x00, 0xff, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x81, 0x1c, 0x63, 0x20, 0x04, 0x38, 0x00},
			{0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			{0x00, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			{0x81, 0x1c, 0x63, 0x20, 0x04, 0x01, 0x00, 0x00},
			{1, 0, 4, 0, 'h', 'i'},
		} {
			f.Add(uint8(i), s)
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, b []byte) {
		_ = decoders[int(which)%len(decoders)]().Unpack(b)
		protocol.ParseRMCPPlusHeader(b)
	})
}
