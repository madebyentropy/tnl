package clienthello

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	MaxClientHelloBytes    = 64 * 1024
	MaxClientHelloRecords  = 8
	ClientHelloReadTimeout = 5 * time.Second
	maxTLSPlaintext        = 16 * 1024
)

const (
	handshakeRecord = 22
	clientHelloType = 1
	serverNameExt   = 0
	alpnExt         = 16
)

type ClientHelloErrorCode string

const (
	ErrorMalformedClientHello  ClientHelloErrorCode = "malformed_client_hello"
	ErrorIncompleteClientHello ClientHelloErrorCode = "incomplete_client_hello"
	ErrorClientHelloTooLarge   ClientHelloErrorCode = "client_hello_too_large"
	ErrorTooManyTLSRecords     ClientHelloErrorCode = "too_many_tls_records"
	ErrorMissingSNI            ClientHelloErrorCode = "missing_sni"
	ErrorDuplicateSNI          ClientHelloErrorCode = "duplicate_sni"
	ErrorUnexpectedTLSRecord   ClientHelloErrorCode = "unexpected_tls_record"
	ErrorClientHelloTimeout    ClientHelloErrorCode = "client_hello_timeout"
)

type ClientHelloError struct {
	Code       ClientHelloErrorCode
	cause      error
	inspection Inspection
}

// Inspection is bounded metadata about bytes already read, not TLS contents.
type Inspection struct {
	Stage         string
	Bytes         int
	Records       int
	ClientHelloID [16]byte
}

func (e *ClientHelloError) Inspection() Inspection { return e.inspection }

func (e *ClientHelloError) Error() string {
	return string(e.Code)
}

// preserve the native cause for classification without printing its text.
func (e *ClientHelloError) Unwrap() error    { return e.cause }
func (e *ClientHelloError) GoString() string { return e.Error() }

type ClientHello struct {
	ServerName string
	// ID is a per-handshake correlation hint, never an identity or grant.
	ID        [16]byte
	Prefix    []byte
	Remainder io.Reader
}

// Replay returns the inspected prefix followed by the unread connection. the
// prefix can be replayed independently until a visitor byte is committed.
func (h ClientHello) Replay() io.Reader {
	return io.MultiReader(bytes.NewReader(h.Prefix), h.Remainder)
}

func InspectClientHello(connection net.Conn) (ClientHello, error) {
	if err := connection.SetReadDeadline(time.Now().Add(ClientHelloReadTimeout)); err != nil {
		return ClientHello{}, &ClientHelloError{Code: ErrorMalformedClientHello, cause: err, inspection: Inspection{Stage: "deadline_setup"}}
	}
	defer connection.SetReadDeadline(time.Time{})
	return inspectClientHello(connection)
}

func inspectClientHello(reader io.Reader) (result ClientHello, resultErr error) {
	var buffered bytes.Buffer
	var handshake []byte
	handshakeLength := -1
	observed := Inspection{}
	defer func() {
		var inspection *ClientHelloError
		if errors.As(resultErr, &inspection) {
			if len(handshake) >= 38 && handshake[0] == clientHelloType {
				digest := sha256.Sum256(handshake[6:38])
				observed.ClientHelloID = [16]byte(digest[:16])
			}
			inspection.inspection = observed
		}
	}()

	for range MaxClientHelloRecords {
		var header [5]byte
		observed.Stage = "record_header"
		n, err := io.ReadFull(reader, header[:])
		observed.Bytes += n
		if err != nil {
			return ClientHello{}, clientHelloReadError(err)
		}
		observed.Records++
		if header[0] != handshakeRecord {
			return ClientHello{}, clientHelloError(ErrorUnexpectedTLSRecord)
		}

		recordLength := int(binary.BigEndian.Uint16(header[3:]))
		if recordLength > maxTLSPlaintext || buffered.Len()+len(header)+recordLength > MaxClientHelloBytes {
			return ClientHello{}, clientHelloError(ErrorClientHelloTooLarge)
		}

		payload := make([]byte, recordLength)
		observed.Stage = "record_payload"
		n, err = io.ReadFull(reader, payload)
		observed.Bytes += n
		handshake = append(handshake, payload[:n]...)
		if err != nil {
			return ClientHello{}, clientHelloReadError(err)
		}
		buffered.Write(header[:])
		buffered.Write(payload)
		observed.Stage = "parse"

		if handshakeLength < 0 && len(handshake) >= 4 {
			if handshake[0] != clientHelloType {
				return ClientHello{}, clientHelloError(ErrorMalformedClientHello)
			}
			handshakeLength = 4 + int(handshake[1])<<16 + int(handshake[2])<<8 + int(handshake[3])
			if handshakeLength > MaxClientHelloBytes {
				return ClientHello{}, clientHelloError(ErrorClientHelloTooLarge)
			}
		}
		if handshakeLength < 0 || len(handshake) < handshakeLength {
			continue
		}

		var probe []byte
		serverName, err := parseClientHello(handshake[4:handshakeLength], &probe)
		if err != nil {
			return ClientHello{}, err
		}
		// normal clients use the random after legacy_version. a direct probe
		// can offer a fresh nonce alongside its normal ALPN without packet capture.
		seed := handshake[6:38]
		if probe != nil {
			seed = probe
		}
		digest := sha256.Sum256(seed)
		return ClientHello{
			ID:         [16]byte(digest[:16]),
			ServerName: serverName,
			Prefix:     bytes.Clone(buffered.Bytes()),
			Remainder:  reader,
		}, nil
	}
	return ClientHello{}, clientHelloError(ErrorTooManyTLSRecords)
}

func parseClientHello(body []byte, probe *[]byte) (string, error) {
	cursor := cryptobyte.String(body)
	var sessionID, cipherSuites, compressionMethods cryptobyte.String
	if !cursor.Skip(2+32) ||
		!cursor.ReadUint8LengthPrefixed(&sessionID) || len(sessionID) > 32 ||
		!cursor.ReadUint16LengthPrefixed(&cipherSuites) || len(cipherSuites) < 2 || len(cipherSuites)%2 != 0 ||
		!cursor.ReadUint8LengthPrefixed(&compressionMethods) || len(compressionMethods) == 0 {
		return "", clientHelloError(ErrorMalformedClientHello)
	}
	if cursor.Empty() {
		return "", clientHelloError(ErrorMissingSNI)
	}

	var extensions cryptobyte.String
	if !cursor.ReadUint16LengthPrefixed(&extensions) || !cursor.Empty() {
		return "", clientHelloError(ErrorMalformedClientHello)
	}

	var serverName string
	seenSNI := false
	seenALPN := false
	for !extensions.Empty() {
		var extensionType uint16
		var extension cryptobyte.String
		if !extensions.ReadUint16(&extensionType) || !extensions.ReadUint16LengthPrefixed(&extension) {
			return "", clientHelloError(ErrorMalformedClientHello)
		}

		switch extensionType {
		case serverNameExt:
			if seenSNI {
				return "", clientHelloError(ErrorDuplicateSNI)
			}
			seenSNI = true
			parsedServerName, err := parseServerName(extension)
			if err != nil {
				return "", err
			}
			serverName = parsedServerName
		case alpnExt:
			if seenALPN {
				return "", clientHelloError(ErrorMalformedClientHello)
			}
			seenALPN = true
			if err := parseALPN(extension, probe); err != nil {
				return "", err
			}
		}
	}

	if serverName == "" {
		return "", clientHelloError(ErrorMissingSNI)
	}
	return serverName, nil
}

func parseServerName(data cryptobyte.String) (string, error) {
	var names cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&names) || !data.Empty() {
		return "", clientHelloError(ErrorMalformedClientHello)
	}

	var serverName string
	for !names.Empty() {
		var nameType uint8
		var name cryptobyte.String
		if !names.ReadUint8(&nameType) || !names.ReadUint16LengthPrefixed(&name) || name.Empty() {
			return "", clientHelloError(ErrorMalformedClientHello)
		}
		if nameType == 0 {
			if serverName != "" {
				return "", clientHelloError(ErrorDuplicateSNI)
			}
			serverName = string(name)
		}
	}
	if serverName == "" {
		return "", clientHelloError(ErrorMissingSNI)
	}
	return serverName, nil
}

func parseALPN(data cryptobyte.String, probe *[]byte) error {
	var protocols cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&protocols) || !data.Empty() || protocols.Empty() {
		return clientHelloError(ErrorMalformedClientHello)
	}

	for !protocols.Empty() {
		var protocol cryptobyte.String
		if !protocols.ReadUint8LengthPrefixed(&protocol) || protocol.Empty() {
			return clientHelloError(ErrorMalformedClientHello)
		}
		const prefix = "tnl-probe-"
		if len(protocol) == len(prefix)+32 && bytes.HasPrefix(protocol, []byte(prefix)) && *probe == nil {
			var nonce [16]byte
			if _, err := hex.Decode(nonce[:], protocol[len(prefix):]); err == nil {
				*probe = nonce[:]
			}
		}
	}
	return nil
}

func clientHelloError(code ClientHelloErrorCode) error {
	return &ClientHelloError{Code: code}
}

func clientHelloReadError(err error) error {
	code := ErrorMalformedClientHello
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		code = ErrorClientHelloTimeout
	} else if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		code = ErrorIncompleteClientHello
	}
	return &ClientHelloError{Code: code, cause: err}
}
