// AERO fork: frameSorter 空洞的有序索引。
//
// 上游用链表线性查找，靠“空洞不超过 1000 个”限制代价。上限放宽到 2 万后，对端可以反复发落在靠后位置的小帧，
// 让每帧遍历整条链表，用很低的带宽占满 CPU。这里按起点分块保存元素指针：查找两次二分，插入删除只挪动一个小块。

package quic

import (
	"slices"

	"github.com/quic-go/quic-go/internal/protocol"
	list "github.com/quic-go/quic-go/internal/utils/linkedlist"
)

// gapChunkMax 是单个分块的元素上限，超过就对半分开。
const gapChunkMax = 256

// gapIndex 按起点升序保存空洞元素；空洞互不相交，起点唯一，原地缩小空洞不改变顺序。
type gapIndex struct {
	chunks [][]*list.Element[byteInterval] // 没有空分块
}

// locate 返回起点不大于 offset 的最后一个元素所在的分块与下标；没有时返回 (-1, -1)。
func (x *gapIndex) locate(offset protocol.ByteCount) (int, int) {
	lo, hi := 0, len(x.chunks) // 找首元素起点大于 offset 的第一个分块
	for lo < hi {
		m := (lo + hi) / 2
		if x.chunks[m][0].Value.Start <= offset {
			lo = m + 1
		} else {
			hi = m
		}
	}
	ci := lo - 1
	if ci < 0 {
		return -1, -1
	}
	c := x.chunks[ci]
	lo, hi = 0, len(c)
	for lo < hi {
		m := (lo + hi) / 2
		if c[m].Value.Start <= offset {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return ci, lo - 1
}

// floor 返回起点不大于 offset 的最后一个空洞；没有时返回 nil。
func (x *gapIndex) floor(offset protocol.ByteCount) *list.Element[byteInterval] {
	ci, i := x.locate(offset)
	if ci < 0 {
		return nil
	}
	return x.chunks[ci][i]
}

func (x *gapIndex) insert(e *list.Element[byteInterval]) {
	if len(x.chunks) == 0 {
		x.chunks = [][]*list.Element[byteInterval]{{e}}
		return
	}
	ci, i := x.locate(e.Value.Start)
	if ci < 0 {
		ci, i = 0, -1
	}
	c := slices.Insert(x.chunks[ci], i+1, e)
	if len(c) <= gapChunkMax {
		x.chunks[ci] = c
		return
	}
	half := len(c) / 2
	right := slices.Clone(c[half:])
	clear(c[half:])
	x.chunks[ci] = c[:half]
	x.chunks = slices.Insert(x.chunks, ci+1, right)
}

func (x *gapIndex) remove(e *list.Element[byteInterval]) {
	ci, i := x.locate(e.Value.Start)
	if ci < 0 || x.chunks[ci][i] != e {
		panic("frame sorter BUG: gap missing from index")
	}
	x.chunks[ci] = slices.Delete(x.chunks[ci], i, i+1)
	if len(x.chunks[ci]) == 0 {
		x.chunks = slices.Delete(x.chunks, ci, ci+1)
	}
}
