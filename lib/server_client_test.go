package rtrlib

import (
	"net"
	"sync"
	"testing"
	"time"
)

type testEventHandler struct {
	mu           sync.Mutex
	connected    int
	disconnected int
}

func (h *testEventHandler) ClientConnected(*Client) {
	h.mu.Lock()
	h.connected++
	h.mu.Unlock()
}

func (h *testEventHandler) ClientDisconnected(*Client) {
	h.mu.Lock()
	h.disconnected++
	h.mu.Unlock()
}

func (h *testEventHandler) HandlePDU(*Client, PDU) {}

func (h *testEventHandler) counts() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.connected, h.disconnected
}

func fillTransmitQueue(c *Client) {
	for i := 0; i < cap(c.transmits); i++ {
		c.transmits <- &PDUCacheReset{}
	}
}

func waitForClients(t *testing.T, s *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(s.GetClientList()) == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d clients, have %d", want, len(s.GetClientList()))
}

func TestSendRawPDUDisconnectsStalledClient(t *testing.T) {
	serverConn, peerConn := net.Pipe()
	defer peerConn.Close()

	handler := &testEventHandler{}
	client := ClientFromConn(serverConn, handler, nil)
	client.sendTimeout = 50 * time.Millisecond
	client.writeTimeout = time.Second

	fillTransmitQueue(client)

	start := time.Now()
	client.SendRawPDU(&PDUCacheReset{})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("SendRawPDU blocked for %v", elapsed)
	}

	select {
	case <-client.done:
	default:
		t.Fatal("stalled client was not disconnected")
	}

	start = time.Now()
	client.SendRawPDU(&PDUCacheReset{})
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("SendRawPDU on a disconnected client blocked for %v", elapsed)
	}

	if _, disconnected := handler.counts(); disconnected != 1 {
		t.Fatalf("disconnect callbacks = %d, want 1", disconnected)
	}
}

func TestNotifyClientsLatestDoesNotBlockOnStalledClient(t *testing.T) {
	handler := &testEventHandler{}
	server := NewServer(ServerConfiguration{ProtocolVersion: PROTOCOL_VERSION_1}, handler, nil)

	serverConn, peerConn := net.Pipe()
	defer peerConn.Close()

	client := ClientFromConn(serverConn, server, nil)
	client.sendTimeout = 100 * time.Millisecond
	client.writeTimeout = time.Second
	server.ClientConnected(client)
	fillTransmitQueue(client)

	start := time.Now()
	server.NotifyClientsLatest()
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("NotifyClientsLatest blocked for %v", elapsed)
	}

	waitForClients(t, server, 0)
}

func TestNotifyClientsLatestReachesHealthyClient(t *testing.T) {
	handler := &testEventHandler{}
	server := NewServer(ServerConfiguration{ProtocolVersion: PROTOCOL_VERSION_1}, handler, nil)

	stalledConn, stalledPeer := net.Pipe()
	defer stalledPeer.Close()
	stalled := ClientFromConn(stalledConn, server, nil)
	stalled.sendTimeout = 100 * time.Millisecond
	stalled.writeTimeout = time.Second
	server.ClientConnected(stalled)
	fillTransmitQueue(stalled)

	healthyConn, healthyPeer := net.Pipe()
	defer healthyPeer.Close()
	healthy := ClientFromConn(healthyConn, server, nil)
	server.ClientConnected(healthy)

	server.NotifyClientsLatest()

	select {
	case pdu := <-healthy.transmits:
		if _, ok := pdu.(*PDUSerialNotify); !ok {
			t.Fatalf("unexpected PDU type %T", pdu)
		}
	case <-time.After(time.Second):
		t.Fatal("healthy client did not receive a serial notify")
	}

	waitForClients(t, server, 1)
}

func TestClientDisconnectsWhenWriteDeadlineExpires(t *testing.T) {
	serverConn, peerConn := net.Pipe()
	defer peerConn.Close()

	client := ClientFromConn(serverConn, nil, nil)
	client.sendTimeout = time.Second
	client.writeTimeout = 50 * time.Millisecond

	go client.Start()
	client.SendRawPDU(&PDUCacheReset{})

	select {
	case <-client.done:
	case <-time.After(2 * time.Second):
		t.Fatal("client was not disconnected after the write deadline")
	}
}

func TestDisconnectIsIdempotent(t *testing.T) {
	handler := &testEventHandler{}
	server := NewServer(ServerConfiguration{ProtocolVersion: PROTOCOL_VERSION_1}, handler, nil)

	serverConn, peerConn := net.Pipe()
	defer peerConn.Close()

	client := ClientFromConn(serverConn, server, nil)
	server.ClientConnected(client)

	client.Disconnect()
	client.Disconnect()

	if _, disconnected := handler.counts(); disconnected != 1 {
		t.Fatalf("disconnect callbacks = %d, want 1", disconnected)
	}
	if clients := server.GetClientList(); len(clients) != 0 {
		t.Fatalf("clients = %d, want 0", len(clients))
	}
}

func TestServerMaxConnectionsFromConfiguration(t *testing.T) {
	server := NewServer(ServerConfiguration{ProtocolVersion: PROTOCOL_VERSION_1, MaxConn: 3}, nil, nil)
	if got := server.GetMaxConnections(); got != 3 {
		t.Fatalf("GetMaxConnections() = %d, want 3", got)
	}
}
