// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

// 清理节点上由旧版中台经 /admin/subs 推送的本地用户副本（ADR-0034：账户状态改由节点经 C4 拉取）。
// 只删节点标记为 center_managed 的；节点自建用户不动。删除前把节点上的完整记录归档，可原样推回。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// pushedCopy 是一条推送副本。Record 是节点上的完整订阅记录（含订阅码与 token，按凭据对待）。
type pushedCopy struct {
	VPSID    uint64          `json:"vps_id"`
	Node     string          `json:"node"`
	Username string          `json:"username"`
	Record   json.RawMessage `json:"record"`
	slug     string
}

// nodeLocalUID 与节点的派生规则一致（edge_ + sha256(slug) 前 8 字节）。
func nodeLocalUID(slug string) string {
	sum := sha256.Sum256([]byte(slug))
	return "edge_" + hex.EncodeToString(sum[:8])
}

// checkNodeFeed 确认节点正在经 C4 取账户状态；否则删掉副本会让在用的账户连不上。
func checkNodeFeed(ctx context.Context, ep EndpointInfo, now time.Time) error {
	var st struct {
		FeedEnabled bool  `json:"feed_enabled"`
		FeedLastOK  int64 `json:"feed_last_ok"`
	}
	if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/status", nil, &st); err != nil {
		return err
	}
	if !st.FeedEnabled || now.Sub(time.Unix(st.FeedLastOK, 0)) > feedFresh {
		return errors.New("node is not pulling the account feed (feed_url/feed_key)")
	}
	return nil
}

// listPushedCopies 列出一个节点上的推送副本。
func listPushedCopies(ctx context.Context, ep EndpointInfo) ([]pushedCopy, error) {
	managed := map[string]string{} // uid → 用户名
	for offset := 0; ; {
		var page struct {
			Items []struct {
				UID           string `json:"uid"`
				Username      string `json:"username"`
				CenterManaged bool   `json:"center_managed"`
			} `json:"items"`
			Total int `json:"total"`
		}
		path := fmt.Sprintf("/admin/v1/users?owner=local&limit=200&offset=%d", offset)
		if err := edgeAPI(ctx, ep, http.MethodGet, path, nil, &page); err != nil {
			return nil, err
		}
		for _, u := range page.Items {
			if u.CenterManaged {
				managed[u.UID] = u.Username
			}
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	if len(managed) == 0 {
		return nil, nil
	}
	var all struct {
		Subs []json.RawMessage `json:"subs"`
	}
	if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/subs", nil, &all); err != nil {
		return nil, err
	}
	var out []pushedCopy
	for _, raw := range all.Subs {
		var rec struct {
			UID  string `json:"uid"`
			Slug string `json:"slug"`
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("decode node record: %w", err)
		}
		uid := rec.UID
		if uid == "" {
			uid = nodeLocalUID(rec.Slug)
		}
		if name, ok := managed[uid]; ok && rec.Slug != "" {
			out = append(out, pushedCopy{VPSID: ep.VPSID, Node: ep.Host, Username: name, Record: raw, slug: rec.Slug})
			delete(managed, uid)
		}
	}
	if len(managed) > 0 { // 找不到完整记录就没法归档，整台节点不动
		return nil, fmt.Errorf("%d pushed users have no full record on the node", len(managed))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// RunPushedCleanup 是命令行入口：mode 为 "list"（只列）或 "apply"（归档后删除）；restore 非空时把归档推回。
// 输出只含节点与用户名，不含订阅码与 token。
func RunPushedCleanup(ctx context.Context, dataDir, mode, restore string, out io.Writer) error {
	if restore == "" && mode != "list" && mode != "apply" {
		return fmt.Errorf("-cleanup-pushed must be list or apply, got %q", mode)
	}
	eps, err := NewEndpointStore(filepath.Join(dataDir, "aero_endpoints.json"))
	if err != nil {
		return err
	}
	if restore != "" {
		return restorePushedCopies(ctx, eps, restore, out)
	}
	list := eps.List()
	sort.Slice(list, func(i, j int) bool { return list[i].VPSID < list[j].VPSID })
	var copies []pushedCopy
	failed := 0
	for _, ep := range list {
		if !ep.Installed || ep.Host == "" {
			continue
		}
		found, err := listPushedCopies(ctx, ep)
		if err == nil && len(found) > 0 {
			err = checkNodeFeed(ctx, ep, time.Now())
		}
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s: skipped: %s\n", ep.Host, safeEdgeErr(err))
			continue
		}
		fmt.Fprintf(out, "%s: %d pushed users\n", ep.Host, len(found))
		for _, c := range found {
			fmt.Fprintf(out, "  %s\n", c.Username)
		}
		copies = append(copies, found...)
	}
	if mode == "apply" && len(copies) > 0 {
		archive := filepath.Join(dataDir, "pushed-cleanup-"+time.Now().UTC().Format("20060102-150405")+".json")
		b, err := json.MarshalIndent(copies, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFileAtomic0600(archive, b); err != nil { // 归档写不下就什么都不删
			return fmt.Errorf("write archive: %w", err)
		}
		fmt.Fprintf(out, "archive: %s\nundo: aero-mid -data %s -restore-pushed %s\n", archive, dataDir, archive)
		removed := 0
		for _, c := range copies {
			ep, ok := eps.Get(c.VPSID)
			if !ok {
				continue
			}
			if err := edgeAPI(ctx, ep, http.MethodDelete, "/admin/subs?slug="+url.QueryEscape(c.slug), nil, nil); err != nil {
				failed++
				// 错误文字里带请求地址（含订阅码），只说是谁
				fmt.Fprintf(out, "%s: delete %s failed\n", c.Node, c.Username)
				continue
			}
			removed++
		}
		fmt.Fprintf(out, "removed %d of %d\n", removed, len(copies))
	}
	if failed > 0 {
		return fmt.Errorf("%d operations failed or were skipped", failed)
	}
	return nil
}

// usernameOf 把节点返回的订阅码换成用户名（订阅码不进输出）。
func usernameOf(copies []pushedCopy, vpsID uint64, slug string) string {
	for _, c := range copies {
		var rec struct {
			Slug string `json:"slug"`
		}
		if c.VPSID == vpsID && json.Unmarshal(c.Record, &rec) == nil && rec.Slug == slug {
			return c.Username
		}
	}
	return "?"
}

func restorePushedCopies(ctx context.Context, eps *EndpointStore, archive string, out io.Writer) error {
	b, err := os.ReadFile(archive)
	if err != nil {
		return err
	}
	var copies []pushedCopy
	if err := json.Unmarshal(b, &copies); err != nil {
		return fmt.Errorf("parse archive: %w", err)
	}
	perNode := map[uint64][]json.RawMessage{}
	for _, c := range copies {
		perNode[c.VPSID] = append(perNode[c.VPSID], c.Record)
	}
	failed := 0
	for id, subs := range perNode {
		ep, ok := eps.Get(id)
		if !ok {
			failed++
			fmt.Fprintf(out, "vps %d: not registered any more\n", id)
			continue
		}
		var res struct {
			Synced  int `json:"synced_count"`
			Skipped []struct {
				Slug   string `json:"slug"`
				Reason string `json:"reason"`
			} `json:"skipped"`
		}
		if err := edgeAPI(ctx, ep, http.MethodPost, "/admin/subs", map[string]any{"subs": subs}, &res); err != nil {
			failed++
			fmt.Fprintf(out, "%s: restore failed: %s\n", ep.Host, safeEdgeErr(err))
			continue
		}
		fmt.Fprintf(out, "%s: restored %d of %d\n", ep.Host, res.Synced, len(subs))
		for _, sk := range res.Skipped {
			fmt.Fprintf(out, "  not restored: %s (%s)\n", usernameOf(copies, id, sk.Slug), sk.Reason)
		}
		if res.Synced != len(subs) {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d nodes not restored", failed)
	}
	return nil
}
