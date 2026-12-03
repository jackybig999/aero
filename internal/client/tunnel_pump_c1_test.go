// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// failConn 的读立即失败，模拟 Start 之后、断线回调注册之前隧道就断了。
type failConn struct{ err error }

func (f failConn) ReadPacket([]byte) (int, error)     { return 0, f.err }
func (f failConn) WritePacket([]byte) ([]byte, error) { return nil, f.err }
func (f failConn) Close() error                       { return nil }

// 数据泵在回调注册前断线：错误必须被记住，注册回调时补发（此前被 disconnectOnce 吞掉，TUN 不再重连）。
func TestPumpDisconnectBeforeCallbackIsDelivered(t *testing.T) {
	boom := errors.New("tunnel gone")
	p := NewIPDataPump(context.Background(), newMockIPv6TunDevice(), failConn{boom}, &atomic.Bool{}, nil)
	p.Start()
	time.Sleep(100 * time.Millisecond) // 让读协程先失败，回调此时仍为空

	got := make(chan error, 2)
	p.SetOnDisconnect(func(err error) { got <- err })
	select {
	case err := <-got:
		if !errors.Is(err, boom) {
			t.Fatalf("callback err = %v, want %v", err, boom)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect before SetOnDisconnect was swallowed")
	}
	select {
	case err := <-got:
		t.Fatalf("callback delivered twice: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = p.Close()
}

// 重连换泵后，旧泵阻塞在网卡读上的协程不得吞掉新泵的第一个包。
func TestRestartWithConnFirstPacketReachesNewConn(t *testing.T) {
	dev := newMockIPv6TunDevice()
	oldConn := newMockIPv6PacketConn()
	e := NewStackEngineWithConn(dev, oldConn, nil)
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	time.Sleep(50 * time.Millisecond) // 让旧泵的读协程进入网卡读

	newConn := newMockIPv6PacketConn()
	if err := e.RestartWithConn(newConn); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	dev.inCh <- ipv4Pkt(64, [4]byte{8, 8, 8, 8})
	select {
	case <-newConn.outCh:
	case <-oldConn.outCh:
		t.Fatal("first packet after reconnect was swallowed by the old pump")
	case <-time.After(2 * time.Second):
		t.Fatal("first packet after reconnect never reached the new conn")
	}
}
