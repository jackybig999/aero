// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"net"
	"sync"
)

// tunReader 把虚拟网卡的读取收敛到一个常驻协程，数据泵经 ReadContext 取包。
// 网卡的 Read 无法被中断：重连换泵时，若旧泵的读协程仍阻塞在 dev.Read，
// 重连后的第一个包会被旧协程读走并丢弃。这里旧泵取消 ctx 就立即退出，包留给新泵；
// 取到包的同时 ctx 恰好被取消时，把包退还给下一个读取方。
type tunReader struct {
	dev      TunDevice
	startOne sync.Once
	ch       chan []byte
	back     chan []byte // 被取消的读取方退还的包，优先于 ch
	done     chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
	err      error // 在 close(done) 之前写入
}

func newTunReader(dev TunDevice) *tunReader {
	return &tunReader{
		dev:  dev,
		ch:   make(chan []byte),
		back: make(chan []byte, 4),
		done: make(chan struct{}),
		stop: make(chan struct{}),
	}
}

func (r *tunReader) loop() {
	defer close(r.done)
	buf := make([]byte, 65535)
	for {
		n, err := r.dev.Read(buf)
		if err != nil {
			r.err = err
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case r.ch <- pkt:
		case <-r.stop:
			r.err = net.ErrClosed
			return
		}
	}
}

// ReadContext 读一个包；ctx 结束时返回 ctx.Err()，不消耗包。
func (r *tunReader) ReadContext(ctx context.Context, b []byte) (int, error) {
	r.startOne.Do(func() { go r.loop() })
	var pkt []byte
	select {
	case pkt = <-r.back:
	default:
		select {
		case pkt = <-r.back:
		case pkt = <-r.ch:
		case <-r.done:
			return 0, r.err
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		select {
		case r.back <- pkt:
		default: // 退还队列已满（极端情况）：丢这一个包，由上层重传
		}
		return 0, ctx.Err()
	}
	return copy(b, pkt), nil
}

func (r *tunReader) Read(b []byte) (int, error)  { return r.ReadContext(context.Background(), b) }
func (r *tunReader) Write(b []byte) (int, error) { return r.dev.Write(b) }
func (r *tunReader) Name() string                { return r.dev.Name() }

// Close 停止读取协程并关闭底层网卡。
func (r *tunReader) Close() error {
	r.shutdown()
	return r.dev.Close()
}

// shutdown 只停止读取协程（不关闭网卡）。
func (r *tunReader) shutdown() { r.stopOnce.Do(func() { close(r.stop) }) }
