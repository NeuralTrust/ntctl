package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ClickHouse native protocol: the client's Hello, and the server's two
// possible answers to it.
const (
	chClientHello     = 0
	chServerHello     = 0
	chServerException = 2
	// chRevision is the protocol revision the probe announces. The server
	// answers any revision it still supports, and the probe reads nothing
	// of its Hello past the packet type.
	chRevision = 54451
)

// ClickHouse error codes that mean the login was refused.
var chAuthCodes = map[int32]bool{
	192: true, // UNKNOWN_USER
	193: true, // WRONG_PASSWORD
	194: true, // REQUIRED_PASSWORD
	516: true, // AUTHENTICATION_FAILED
}

// checkClickHouse logs in over the native protocol, as DataCore and
// AlertEngine do: TLS when they use it, verified against the system roots,
// then the client Hello with the user and password. The server answers with
// its own Hello or an exception. With noLogin it stops after TLS.
func checkClickHouse(conn net.Conn, t Target, o Options, host, user string, noLogin bool) (string, string) {
	defer func() { _ = conn.Close() }()
	useTLS, _ := strconv.ParseBool(o.get(t.TLS))
	if useTLS {
		tc := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: o.SystemRoots})
		if err := tc.Handshake(); err != nil {
			return StepTLS, err.Error()
		}
		conn = tc
	}
	if noLogin {
		return StepOK, ""
	}
	if user == "" {
		user = "default"
	}
	var b bytes.Buffer
	chUvarint(&b, chClientHello)
	chString(&b, "ntctl-probe")
	chUvarint(&b, 1)
	chUvarint(&b, 0)
	chUvarint(&b, chRevision)
	chString(&b, "") // the user's default database: the workloads create theirs
	chString(&b, user)
	chString(&b, o.get(t.Password))
	closed := func(err error) (string, string) {
		if !useTLS {
			return StepTLS, "the server closed the connection (" + err.Error() + "): it may accept TLS only, and these workloads do not use TLS"
		}
		return StepServer, "the server closed the connection: " + err.Error()
	}
	if _, err := conn.Write(b.Bytes()); err != nil {
		return closed(err)
	}
	rd := bufio.NewReader(conn)
	kind, err := binary.ReadUvarint(rd)
	if err != nil {
		return closed(err)
	}
	switch kind {
	case chServerHello:
		return StepOK, ""
	case chServerException:
		code, msg, err := chException(rd)
		if err != nil {
			return StepServer, "reading the server's error: " + err.Error()
		}
		if chAuthCodes[code] {
			return StepAuth, msg
		}
		return StepServer, msg
	}
	if !useTLS && kind == 0x15 { // a TLS alert record: the port speaks TLS
		return StepTLS, "the server answered with TLS, and these workloads do not use TLS"
	}
	return StepServer, "the server does not answer as ClickHouse does"
}

// chException reads an exception packet's code and message.
func chException(rd *bufio.Reader) (int32, string, error) {
	var code int32
	if err := binary.Read(rd, binary.LittleEndian, &code); err != nil {
		return 0, "", err
	}
	if _, err := chReadString(rd); err != nil { // the exception's name
		return 0, "", err
	}
	msg, err := chReadString(rd)
	if err != nil {
		return 0, "", err
	}
	return code, chMessage(code, msg), nil
}

// chMessage is the server's message on one line, with its code.
func chMessage(code int32, msg string) string {
	msg = strings.TrimSpace(strings.SplitN(msg, "\n", 2)[0])
	if code != 0 && !strings.Contains(msg, "Code: ") {
		msg = fmt.Sprintf("%s (Code: %d)", msg, code)
	}
	return msg
}

func chUvarint(b *bytes.Buffer, v uint64) {
	b.Write(binary.AppendUvarint(nil, v))
}

func chString(b *bytes.Buffer, s string) {
	chUvarint(b, uint64(len(s)))
	b.WriteString(s)
}

func chReadString(rd *bufio.Reader) (string, error) {
	n, err := binary.ReadUvarint(rd)
	if err != nil {
		return "", err
	}
	if n > 1<<16 {
		return "", errors.New("the server sent an oversized string")
	}
	buf := make([]byte, n)
	_, err = io.ReadFull(rd, buf)
	return string(buf), err
}

// chCode finds ClickHouse's "Code: N." in an HTTP error body.
var chCode = regexp.MustCompile(`Code: (\d+)`)

// checkClickHouseHTTP runs SELECT 1 on the endpoint as the ClickStack
// collector logs in: HTTPS when its URL says so, verified against the system
// roots, with the user and password as basic auth. It uses the connection
// the check opened. With noLogin it stops after TLS.
func checkClickHouseHTTP(ctx context.Context, conn net.Conn, t Target, o Options, endpoint *url.URL, user string, noLogin bool) (string, string) {
	defer func() { _ = conn.Close() }()
	useTLS := endpoint.Scheme == "https"
	if useTLS {
		tc := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: endpoint.Hostname(), RootCAs: o.SystemRoots})
		if err := tc.HandshakeContext(ctx); err != nil {
			return StepTLS, err.Error()
		}
		conn = tc
	}
	if noLogin {
		return StepOK, ""
	}
	u := *endpoint
	u.Path = strings.TrimSuffix(u.Path, "/") + "/"
	u.RawQuery = url.Values{"query": {"SELECT 1"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return StepConfig, err.Error()
	}
	if user == "" {
		user = "default"
	}
	req.SetBasicAuth(user, o.get(t.Password))
	req.Header.Set("Connection", "close")
	if err := req.Write(conn); err != nil {
		return StepServer, err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		if !useTLS {
			return StepTLS, "the server closed the connection (" + err.Error() + "): it may accept HTTPS only, and the endpoint is http://"
		}
		return StepServer, "the server closed the connection: " + err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK {
		return StepOK, ""
	}
	text := strings.TrimSpace(string(body))
	if !useTLS && resp.StatusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(text), "https") {
		return StepTLS, "the server takes HTTPS only, and the endpoint is http://"
	}
	var code int32
	if m := chCode.FindStringSubmatch(text); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 32)
		code = int32(n)
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if text != "" {
		msg += ": " + chMessage(0, text)
	}
	if chAuthCodes[code] || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return StepAuth, msg
	}
	return StepServer, msg
}
