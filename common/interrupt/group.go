package interrupt

import (
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing/common/x/list"
)

type Group struct {
	access      sync.Mutex
	connections list.List[*groupConnItem]
	generation  uint64
}

type groupConnItem struct {
	conn       io.Closer
	isExternal bool
	generation uint64
}

func NewGroup() *Group {
	return &Group{}
}

func (g *Group) Add(closer io.Closer, isExternal bool) (remove func()) {
	g.access.Lock()
	defer g.access.Unlock()
	element := g.connections.PushBack(&groupConnItem{closer, isExternal, g.generation})
	return func() {
		g.access.Lock()
		defer g.access.Unlock()
		g.connections.Remove(element)
	}
}

func (g *Group) NewConn(conn net.Conn, isExternal bool) net.Conn {
	return g.newConn(conn, isExternal, false)
}

// NewConnWithCloseRequest registers a connection whose Close starts an
// idempotent request and can report a different result once it completes.
func (g *Group) NewConnWithCloseRequest(conn net.Conn, isExternal bool) net.Conn {
	return g.newConn(conn, isExternal, true)
}

func (g *Group) newConn(conn net.Conn, isExternal, closeRequest bool) net.Conn {
	g.access.Lock()
	defer g.access.Unlock()
	wrapper := &Conn{Conn: conn, group: g, closeRequest: closeRequest}
	wrapper.element = g.connections.PushBack(&groupConnItem{wrapper, isExternal, g.generation})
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
	wrapper.element = g.connections.PushBack(&groupConnItem{wrapper, isExternal, g.generation})
	return wrapper
}

// Len reports the connections still tracked by the group.
func (g *Group) Len() int {
	g.access.Lock()
	defer g.access.Unlock()
	return g.connections.Len()
}

func (g *Group) Interrupt(interruptExternalConnections bool) {
	g.interrupt(interruptExternalConnections, nil)
}

// Transition publishes a selection while registration is serialized. Its
// deferred effect only interrupts connections registered before publication.
func (g *Group) Transition(publish func() bool, interruptExternalConnections bool) func() {
	g.access.Lock()
	defer g.access.Unlock()
	if !publish() {
		return nil
	}
	previous := g.generation
	g.generation++
	return func() { g.interrupt(interruptExternalConnections, &previous) }
}

func (g *Group) interrupt(interruptExternalConnections bool, through *uint64) {
	g.access.Lock()
	var closers []io.Closer
	for element := g.connections.Front(); element != nil; {
		if through != nil && element.Value.generation > *through {
			break
		}
		nextElement := element.Next()
		if !element.Value.isExternal || interruptExternalConnections {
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
