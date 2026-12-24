// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

// 管理员接口：账号、套餐、订单、账本、收款渠道、节点分配。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/aero-protocol/aero/internal/pay"
)

func (s *accountAPI) admin(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who, err := s.session(r)
		if err == nil && !who.Admin {
			respondForbidden(w)
			return
		}
		var data any
		if err == nil {
			data, err = h(w, r, who)
		}
		respond(w, r, data, err)
	}
}

func respondForbidden(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"code":1003,"message":"admin privilege required"}`)) // 客户端断开时无处可报
}

func (s *accountAPI) registerAdmin(mux *http.ServeMux) {
	for pattern, h := range map[string]handler{
		"POST /api/v1/auth/username":                         s.changeUsername,
		"GET /api/v1/admin/accounts":                         s.accounts,
		"GET /api/v1/admin/accounts/{uid}":                   s.accountDetail,
		"POST /api/v1/admin/accounts/{uid}/disabled":         s.setDisabled,
		"POST /api/v1/admin/accounts/{uid}/close":            s.closeAccount,
		"POST /api/v1/admin/accounts/{uid}/password":         s.setPassword,
		"POST /api/v1/admin/accounts/{uid}/grant":            s.grant,
		"POST /api/v1/admin/accounts/{uid}/reset-link":       s.resetLink,
		"PUT /api/v1/admin/accounts/{uid}/nodes":             s.setNodes,
		"POST /api/v1/admin/accounts/{uid}/cancel-autorenew": s.cancelRenew,
		"POST /api/v1/admin/accounts/{uid}/force-canceled":   s.forceCanceled,
		"GET /api/v1/admin/nodes":                            s.dispatchNodes,
		"GET /api/v1/admin/plans":                            s.allPlans,
		"PUT /api/v1/admin/plans/{code}":                     s.savePlan,
		"GET /api/v1/admin/orders":                           s.orders,
		"POST /api/v1/admin/orders/{no}/confirm":             s.confirm,
		"POST /api/v1/admin/orders/{no}/refund":              s.refund,
		"POST /api/v1/admin/orders/{no}/record-refund":       s.recordRefund,
		"POST /api/v1/admin/orders/{no}/approve":             s.approve,
		"GET /api/v1/admin/ledger":                           s.ledger,
		"GET /api/v1/admin/channels":                         s.channels,
		"PUT /api/v1/admin/channels/{name}":                  s.saveChannel,
	} {
		mux.HandleFunc(pattern, s.admin(h))
	}
}

// pageQuery 读分页参数；非法值按默认。
func pageQuery(r *http.Request) (limit, offset int) {
	limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	return limit, offset
}

type profileView struct {
	UID          string `json:"uid"`
	Username     string `json:"username"`
	Email        string `json:"email"`
	Phone        string `json:"phone"`
	Status       string `json:"status"`
	Admin        bool   `json:"admin"`
	PlanCode     string `json:"plan_code"`
	PaidUntil    int64  `json:"paid_until"`
	TrafficLimit int64  `json:"traffic_limit"`
	MaxDevices   int    `json:"max_devices"`
	AutoRenew    string `json:"auto_renew"`
	CreatedAt    int64  `json:"created_at"`
}

func viewProfile(p pay.Profile) profileView {
	return profileView{p.UID, p.Username, p.Email, p.Phone, p.Status, p.Admin, p.PlanCode, p.PaidUntil,
		p.TrafficLimit, p.MaxDevices, p.AutoRenew, p.CreatedAt}
}

func (s *accountAPI) accounts(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	limit, offset := pageQuery(r)
	list, err := s.pay.Profiles(r.Context(), limit, offset)
	if err != nil {
		return nil, err
	}
	out := make([]profileView, 0, len(list))
	for _, p := range list {
		out = append(out, viewProfile(p))
	}
	return out, nil
}

type detailView struct {
	Account profileView `json:"account"`
	Orders  []orderView `json:"orders"`
	URL     string      `json:"url"`
	Primary uint64      `json:"primary"`
	Standby []uint64    `json:"standby"`
}

func (s *accountAPI) accountDetail(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	uid := r.PathValue("uid")
	p, err := s.pay.Profile(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	orders, err := s.pay.Orders(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	link, err := s.dispatch.Link(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	return detailView{viewProfile(p), viewOrders(orders), link.URL, link.Primary, link.Standby}, nil
}

func (s *accountAPI) setDisabled(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Disabled bool `json:"disabled"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return cancelling(s.pay.SetDisabled(r.Context(), who.Username, r.PathValue("uid"), in.Disabled))
}

func (s *accountAPI) closeAccount(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	return nil, s.pay.CloseAccount(r.Context(), who.Username, r.PathValue("uid"))
}

func (s *accountAPI) setPassword(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return nil, s.pay.SetPassword(r.Context(), who.Username, r.PathValue("uid"), in.Password)
}

func (s *accountAPI) grant(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Plan string `json:"plan_code"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return nil, s.pay.Grant(r.Context(), who.Username, r.PathValue("uid"), in.Plan)
}

func (s *accountAPI) resetLink(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	uid := r.PathValue("uid")
	if err := s.pay.Audit(r.Context(), who.Username, "reset_link", uid); err != nil {
		return nil, err
	}
	return nil, s.dispatch.ResetLink(r.Context(), uid)
}

func (s *accountAPI) setNodes(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Primary uint64   `json:"primary"`
		Standby []uint64 `json:"standby"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	uid := r.PathValue("uid")
	if _, err := s.pay.Profile(r.Context(), uid); err != nil {
		return nil, err // 不给不存在的账号留分配记录
	}
	if err := s.pay.Audit(r.Context(), who.Username, fmt.Sprintf("set_nodes primary=%d standby=%v", in.Primary, in.Standby), uid); err != nil {
		return nil, err
	}
	return nil, s.dispatch.SetNodes(r.Context(), uid, in.Primary, in.Standby...)
}

func (s *accountAPI) cancelRenew(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	uid := r.PathValue("uid")
	if err := s.pay.Audit(r.Context(), who.Username, "cancel_auto_renew", uid); err != nil {
		return nil, err
	}
	return cancelling(s.pay.CancelAutoRenew(r.Context(), uid))
}

func (s *accountAPI) forceCanceled(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	return nil, s.pay.ForceCanceled(r.Context(), who.Username, r.PathValue("uid"))
}

type nodeView struct {
	ID     uint64 `json:"id"`
	Domain string `json:"domain"`
}

func (s *accountAPI) dispatchNodes(http.ResponseWriter, *http.Request, pay.Account) (any, error) {
	out := []nodeView{}
	for _, n := range s.nodes() {
		out = append(out, nodeView{n.ID, n.Domain})
	}
	return out, nil
}

func (s *accountAPI) allPlans(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	return s.plans(r, false)
}

func (s *accountAPI) savePlan(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in planView
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return nil, s.pay.SavePlan(r.Context(), who.Username, pay.Plan{Code: r.PathValue("code"), Name: in.Name,
		Terms:      pay.Terms{Months: in.Months, Days: in.Days, TrafficLimit: in.TrafficLimit, MaxDevices: in.MaxDevices},
		PriceCents: in.PriceCents, Currency: in.Currency, OnSale: in.OnSale, Sort: in.Sort})
}

func (s *accountAPI) orders(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	limit, offset := pageQuery(r)
	list, err := s.pay.AllOrders(r.Context(), r.URL.Query().Get("status"), limit, offset)
	if err != nil {
		return nil, err
	}
	return viewOrders(list), nil
}

func (s *accountAPI) confirm(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Ref      string `json:"external_ref"`
		Amount   int64  `json:"amount_cents"`
		Currency string `json:"currency"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return nil, s.pay.ConfirmManual(r.Context(), who.Username, r.PathValue("no"), in.Ref, in.Amount, in.Currency)
}

func (s *accountAPI) refund(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Before int64 `json:"refunded_before"`
		Amount int64 `json:"amount_cents"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return nil, s.pay.Refund(r.Context(), who.Username, r.PathValue("no"), in.Before, in.Amount)
}

func (s *accountAPI) recordRefund(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Ref    string `json:"external_ref"`
		Amount int64  `json:"amount_cents"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return nil, s.pay.RecordRefund(r.Context(), who.Username, r.PathValue("no"), in.Ref, in.Amount)
}

func (s *accountAPI) approve(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	return nil, s.pay.ApproveReview(r.Context(), who.Username, r.PathValue("no"))
}

type ledgerView struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	Amount   int64  `json:"amount_cents"`
	Tax      int64  `json:"tax_cents"`
	Currency string `json:"currency"`
	OrderNo  string `json:"order_no"`
	Channel  string `json:"channel"`
	Ref      string `json:"ref"`
	Operator string `json:"operator"`
	At       int64  `json:"at"`
}

type sumView struct {
	Currency string `json:"currency"`
	Kind     string `json:"kind"`
	Amount   int64  `json:"amount_cents"`
	Count    int64  `json:"count"`
}

func (s *accountAPI) ledger(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	limit, offset := pageQuery(r)
	entries, sums, err := s.pay.Ledger(r.Context(), limit, offset)
	if err != nil {
		return nil, err
	}
	rows := make([]ledgerView, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, ledgerView{e.ID, e.Kind, e.AmountCents, e.TaxCents, e.Currency, e.OrderNo, e.Channel, e.Ref,
			e.Operator, e.At.Unix()})
	}
	totals := make([]sumView, 0, len(sums))
	for _, m := range sums {
		totals = append(totals, sumView{m.Currency, m.Kind, m.AmountCents, m.Count})
	}
	return map[string]any{"entries": rows, "summary": totals}, nil
}

type channelInfoView struct {
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	AutoRenew    bool   `json:"auto_renew"`
	Instructions string `json:"instructions"`
}

func (s *accountAPI) channels(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	list, err := s.pay.Channels(r.Context())
	if err != nil {
		return nil, err
	}
	out := make([]channelInfoView, 0, len(list))
	for _, c := range list {
		out = append(out, channelInfoView{c.Name, c.Enabled, c.AutoRenew, c.Instructions})
	}
	return out, nil
}

func (s *accountAPI) saveChannel(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Enabled bool            `json:"enabled"`
		Config  json.RawMessage `json:"config"` // 省略 = 沿用已存配置
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	if string(bytes.TrimSpace(in.Config)) == "null" {
		in.Config = nil
	}
	return nil, s.pay.SaveChannel(r.Context(), who.Username, r.PathValue("name"), in.Config, in.Enabled)
}
