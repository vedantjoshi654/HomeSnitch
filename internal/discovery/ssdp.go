package discovery

import (
	"bufio"
	"bytes"
	"net/textproto"
	"strings"
)

// parseSSDP extracts device-advertisement headers from an SSDP NOTIFY or
// HTTP response. M-SEARCH requests are ignored unless they carry a SERVER
// header, because a phone browsing for TVs is not itself a TV.
func parseSSDP(payload []byte, srcMAC, ipSrc string) (Signal, bool) {
	if len(payload) < 8 || !IsValidUnicastMAC(srcMAC) {
		return Signal{}, false
	}
	head := payload
	if i := bytes.Index(payload, []byte("\r\n\r\n")); i >= 0 {
		head = payload[:i]
	}
	headText := string(head)
	first, rest, _ := strings.Cut(headText, "\r\n")
	first = strings.TrimSpace(first)
	upper := strings.ToUpper(first)
	if !strings.HasPrefix(upper, "NOTIFY ") && !strings.HasPrefix(upper, "HTTP/") && !strings.HasPrefix(upper, "M-SEARCH ") {
		return Signal{}, false
	}
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(rest + "\r\n")))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return Signal{}, false
	}
	server := sanitizeText(hdr.Get("Server"))
	nt := sanitizeText(hdr.Get("NT"))
	st := sanitizeText(hdr.Get("ST"))
	usn := sanitizeText(hdr.Get("USN"))
	typ := nt
	if typ == "" {
		typ = st
	}
	if typ == "" || strings.EqualFold(typ, "ssdp:all") || strings.EqualFold(typ, "upnp:rootdevice") {
		// USN often carries a useful device type after "::".
		if _, after, ok := strings.Cut(usn, "::"); ok {
			typ = after
		}
	}
	if server == "" && typ == "" {
		return Signal{}, false
	}
	if strings.HasPrefix(upper, "M-SEARCH ") && server == "" {
		return Signal{}, false
	}
	return Signal{Kind: SignalSSDP, MAC: srcMAC, IP: ipSrc, SSDPServer: server, SSDPType: typ}, true
}
