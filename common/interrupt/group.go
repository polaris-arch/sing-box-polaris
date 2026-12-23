package interrupt

import (
	"io"
	"net"
	"sync"

	N "github.com/sagernet/sing/common/network"

	"github.com/sagernet/sing/common/x/list"
)

type Group struct {
	access      sync.Mutex
	connections list.List[*groupConnItem]
	generation  uint64
}

// A single registration queue preserves close order between protocol-specific
// connections and callers registered against the whole outbound group.
type Networks uint32

const (
	TCP Networks = 1 << iota
	UDP
	Both = TCP | UDP
)

func ForNetwork(network string) Networks {
	switch network {
	case N.NetworkTCP:
		return TCP
	case N.NetworkUDP:
		return UDP
	default:
		return Both
	}
}

type groupConnItem struct {
	networks   Networks
	conn       io.Closer
	isExternal bool
	generation uint64
}

func NewGroup() *Group {
	return &Group{}
}

func (g *Group) Add(closer io.Closer, isExternal bool) (remove func()) {
	return g.AddNetwork(Both, closer, isExternal)
}

func (g *Group) AddNetwork(networks Networks, closer io.Closer, isExternal bool) func() {
	g.access.Lock()
	defer g.access.Unlock()
	element := g.connections.PushBack(&groupConnItem{networks, closer, isExternal, g.generation})
	return func() {
		g.access.Lock()
		defer g.access.Unlock()
		g.connections.Remove(element)
	}
}

func (g *Group) NewConn(conn net.Conn, isExternal bool) net.Conn {
	return g.NewNetworkConn(Both, conn, isExternal, false)
}

// closeRequest marks an idempotent close with separately observed completion.
func (g *Group) NewNetworkConn(networks Networks, conn net.Conn, isExternal, closeRequest bool) net.Conn {
	g.access.Lock()
	defer g.access.Unlock()
	wrapper := &Conn{Conn: conn, group: g, closeRequest: closeRequest}
	wrapper.element = g.connections.PushBack(&groupConnItem{networks, wrapper, isExternal, g.generation})
	return wrapper
}

func (g *Group) NewPacketConn(conn net.PacketConn, isExternal bool) net.PacketConn {
	return g.newPacketConn(conn, isExternal, false)
}

// NewPacketConnWithCloseRequest registers a packet connection whose Close
// starts an idempotent request and can report a different result after completion.
func (g *Group) NewPacketConnWithCloseRequest(conn net.PacketConn, isExternal bool) net.PacketConn {
	return g.newPacketConn(conn, isExternal, true)
}

func (g *Group) newPacketConn(conn net.PacketConn, isExternal, closeRequest bool) net.PacketConn {
	g.access.Lock()
	defer g.access.Unlock()
	wrapper := newPacketConn(g, conn)
	if closeRequest {
		wrapper.closeRequestParent = conn
	}
	wrapper.element = g.connections.PushBack(&groupConnItem{UDP, wrapper, isExternal, g.generation})
	return wrapper
}

// Len reports the connections still tracked by the group.
func (g *Group) Len() int {
	g.access.Lock()
	defer g.access.Unlock()
	return g.connections.Len()
}

func (g *Group) Interrupt(interruptExternalConnections bool) {
	g.InterruptNetworks(Both, interruptExternalConnections)
}

func (g *Group) InterruptNetworks(networks Networks, external bool) {
	g.interrupt(networks, external, nil)
}

// Transition publishes a selection while registration is serialized. Its
// deferred effect only interrupts connections registered before publication.
func (g *Group) Transition(publish func() bool, interruptExternalConnections bool, networks Networks) func() {
	g.access.Lock()
	defer g.access.Unlock()
	if !publish() {
		return nil
	}
	previous := g.generation
	g.generation++
	return func() { g.interrupt(networks, interruptExternalConnections, &previous) }
}

func (g *Group) interrupt(networks Networks, interruptExternalConnections bool, through *uint64) {
	if networks == 0 {
		return
	}
	g.access.Lock()
	var closers []io.Closer
	for element := g.connections.Front(); element != nil; {
		if through != nil && element.Value.generation > *through {
			break
		}
		nextElement := element.Next()
		if element.Value.networks&networks != 0 && (!element.Value.isExternal || interruptExternalConnections) {
			closers = append(closers, element.Value.conn)
			g.connections.Remove(element)
		}
		element = nextElement
	}
	g.access.Unlock()
	for _, closer := range closers {
		closer.Close()
	}
}
