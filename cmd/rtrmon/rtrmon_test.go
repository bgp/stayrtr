package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"

	"github.com/bgp/stayrtr/prefixfile"
)

func TestBuildNewVrpMap_expiry(t *testing.T) {
	stuff := testDataFile()
	emptyFile := &prefixfile.RPKIList{
		Metadata:   prefixfile.MetaData{},
		ROA:        []prefixfile.VRPJson{},
		BgpSecKeys: []prefixfile.BgpSecKeyJson{},
	}

	now := time.Now()
	log := log.WithField("client", "TestBuildNewVrpMap_expiry")

	res, inGracePeriod := BuildNewVrpMap(log, make(VRPMap), stuff, now)
	if inGracePeriod != 0 {
		t.Errorf("Initial build does not have objects in grace period")
	}

	_, inGracePeriodPreserved := BuildNewVrpMap(log, res, emptyFile, now.Add(time.Minute*10))
	if inGracePeriodPreserved != len(res) {
		t.Errorf("All objects are in grace period")
	}

	// Objects are kept in grace period
	// 1s before grace period ends
	t1 := now.Add(*GracePeriod).Add(-time.Second * 1)
	res, inGracePeriod = BuildNewVrpMap(log, res, emptyFile, t1)

	assertLastSeenMatchesTimeCount(t, res, t1, 0)
	assertLastSeenMatchesTimeCount(t, res, now, len(stuff.ROA))
	if inGracePeriod != len(stuff.ROA) {
		t.Errorf("All objects should be in grace period. Expected: %d, actual: %d", len(stuff.ROA), inGracePeriod)
	}

	// 1s after grace period ends, they are removed
	res, inGracePeriod = BuildNewVrpMap(log, res, emptyFile, now.Add(*GracePeriod).Add(time.Second*1))
	if len(res) != 0 {
		t.Errorf("Expected no objects to be left after grace period, actual: %d", len(res))
	}
	if inGracePeriod != 0 {
		t.Errorf("Expected 0 objects in grace period, actual: %d", inGracePeriod)
	}
}

func TestBuildNewVrpMap_firsSeen_lastSeen(t *testing.T) {
	t0 := time.Now()
	log := log.WithField("client", "TestBuildNewVrpMap_firstSeen_lastSeen")
	stuff := testDataFile()

	var res, _ = BuildNewVrpMap(log, make(VRPMap), stuff, t0)

	// All have firstSeen + lastSeen equal to t0
	assertFirstSeenMatchesTimeCount(t, res, t0, len(stuff.ROA))
	assertLastSeenMatchesTimeCount(t, res, t0, len(stuff.ROA))
	assertVisibleMatchesTimeCount(t, res, len(stuff.ROA))

	// Supply same data again later
	t1 := t0.Add(time.Minute * 10)
	res, _ = BuildNewVrpMap(log, res, stuff, t1)

	// FirstSeen is constant, LastSeen gets updated, none removed
	assertFirstSeenMatchesTimeCount(t, res, t0, len(stuff.ROA))
	assertLastSeenMatchesTimeCount(t, res, t1, len(stuff.ROA))
	assertVisibleMatchesTimeCount(t, res, len(stuff.ROA))

	// Supply one new VRP, expect one at new time, others at old time
	otherStuff := []prefixfile.VRPJson{
		{
			Prefix: "2001:DB8::/32",
			Length: 48,
			ASN:    65536,
			TA:     "testrir",
		},
	}
	otherStuffFile := prefixfile.RPKIList{
		Metadata:   prefixfile.MetaData{},
		ROA:        otherStuff,
		BgpSecKeys: []prefixfile.BgpSecKeyJson{},
	}
	t2 := t1.Add(time.Minute * 10)
	res, _ = BuildNewVrpMap(log, res, &otherStuffFile, t2)

	// LastSeen gets updated just for the new item
	assertFirstSeenMatchesTimeCount(t, res, t0, len(stuff.ROA))
	assertLastSeenMatchesTimeCount(t, res, t1, len(stuff.ROA))

	assertFirstSeenMatchesTimeCount(t, res, t2, len(otherStuff))
	assertLastSeenMatchesTimeCount(t, res, t2, len(otherStuff))
	assertVisibleMatchesTimeCount(t, res, len(otherStuff))
}

func assertFirstSeenMatchesTimeCount(t *testing.T, vrps VRPMap, pit time.Time, expected int) {
	actual := countMatches(vrps, func(vrp *VRPJsonSimple) bool { return vrp.FirstSeen == pit.Unix() })
	if actual != expected {
		t.Errorf("Expected %d VRPs to have FirstSeen of %v, actual: %d", expected, pit, actual)
	}
}

func assertLastSeenMatchesTimeCount(t *testing.T, vrps VRPMap, pit time.Time, expected int) {
	actual := countMatches(vrps, func(vrp *VRPJsonSimple) bool { return vrp.LastSeen == pit.Unix() })
	if actual != expected {
		t.Errorf("Expected %d VRPs to have LastSeen of %v, actual: %d", expected, pit, actual)
	}
}

func assertVisibleMatchesTimeCount(t *testing.T, vrps VRPMap, expected int) {
	actual := countMatches(vrps, func(vrp *VRPJsonSimple) bool { return vrp.Visible })
	if actual != expected {
		t.Errorf("Expected %d VRPs to be visible, actual: %d", expected, actual)
	}
}

type extractor func(object *VRPJsonSimple) bool

func countMatches(vrps VRPMap, e extractor) int {
	matches := 0
	for _, entry := range vrps {
		if e(entry) {
			matches++
		}
	}

	return matches
}

func testData() []prefixfile.VRPJson {
	var stuff []prefixfile.VRPJson
	stuff = append(stuff,
		prefixfile.VRPJson{
			Prefix: "192.168.0.0/24",
			Length: 24,
			ASN:    65537,
			TA:     "testrir",
		},
		prefixfile.VRPJson{
			Prefix: "192.168.0.0/24",
			Length: 24,
			ASN:    65536,
			TA:     "testrir",
		},
		prefixfile.VRPJson{
			Prefix: "2001:db8::/32",
			Length: 33,
			ASN:    "AS64496",
			TA:     "testrir",
		},
		prefixfile.VRPJson{
			Prefix: "192.168.1.0/24",
			Length: 25,
			ASN:    64497,
			TA:     "testrir",
		},
	)

	return stuff
}

func testDataFile() *prefixfile.RPKIList {
	stuff := prefixfile.RPKIList{
		Metadata:   prefixfile.MetaData{},
		ROA:        testData(),
		BgpSecKeys: []prefixfile.BgpSecKeyJson{},
	}
	return &stuff
}

func TestNewClientValidationSettings(t *testing.T) {
	client := NewClient(true, true, "sha256key")
	if !client.ValidateCert || !client.ValidateSSH || client.SSHServerKey != "sha256key" {
		t.Fatalf("validation settings not applied: %+v", client)
	}
}

func TestTLSConfigValidation(t *testing.T) {
	validated := NewClient(true, false, "").tlsConfig()
	if validated.InsecureSkipVerify {
		t.Fatal("validated TLS config disables certificate checking")
	}
	if validated.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %d, want %d", validated.MinVersion, tls.VersionTLS12)
	}

	unvalidated := NewClient(false, false, "").tlsConfig()
	if !unvalidated.InsecureSkipVerify {
		t.Fatal("unvalidated TLS config verifies certificates")
	}
}

func TestSSHHostKeyValidation(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
	fingerprint := strings.TrimPrefix(ssh.FingerprintSHA256(key), "SHA256:")

	client := NewClient(true, true, fingerprint)
	if err := client.sshHostKeyCallback(1)("host", addr, key); err != nil {
		t.Fatalf("valid host key rejected: %v", err)
	}

	client.SSHServerKey = "different"
	if err := client.sshHostKeyCallback(1)("host", addr, key); err == nil {
		t.Fatal("unexpected host key accepted")
	}

	unvalidated := NewClient(true, false, "")
	if err := unvalidated.sshHostKeyCallback(1)("host", addr, key); err != nil {
		t.Fatalf("host key rejected when validation is disabled: %v", err)
	}
}

func TestTLSConfigRejectsSelfSignedCertificate(t *testing.T) {
	certificate := selfSignedCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				tlsConn.Handshake()
			}
			conn.Close()
		}
	}()

	if _, err := tls.Dial("tcp", listener.Addr().String(), NewClient(true, false, "").tlsConfig()); err == nil {
		t.Fatal("connection to a self-signed certificate succeeded with validation enabled")
	}
	conn, err := tls.Dial("tcp", listener.Addr().String(), NewClient(false, false, "").tlsConfig())
	if err != nil {
		t.Fatalf("connection with validation disabled failed: %v", err)
	}
	conn.Close()
}

func selfSignedCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wrong.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"wrong.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
