// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

// 账号、下单与回调的 HTTP 接口（ADR-0035）。这里是 pay 与 sub 的装配点。

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aero-protocol/aero/internal/ops"
	"github.com/aero-protocol/aero/internal/pay"
	"github.com/aero-protocol/aero/internal/sub"
)

const (
	maxBody         = 64 << 10
	maxOpsBody      = 1 << 20
	maxLogin        = 254 // 邮箱上限；超长的登录名不进限速表
	loginPerMinute  = 30  // 单个来源的登录尝试
	loginFailures   = 8   // 单个来源对单个账号
	failureWindow   = 15 * time.Minute
	registerPerHour = 10
	resetPerHour    = 10
	callbackPerMin  = 300
)

var errTooMany = errors.New("too many requests, try again later")

type accountAPI struct {
	pay      *pay.Service
	dispatch *sub.Dispatcher
	nodes    func() []sub.DispatchNode
	now      func() time.Time

	logins, failures, registers, resets, callbacks *limiter
}

func newAccountAPI(service *pay.Service, dispatch *sub.Dispatcher, nodes func() []sub.DispatchNode) *accountAPI {
	return &accountAPI{pay: service, dispatch: dispatch, nodes: nodes, now: time.Now,
		logins:    newLimiter(loginPerMinute, time.Minute),
		failures:  newLimiter(loginFailures, failureWindow),
		registers: newLimiter(registerPerHour, time.Hour),
		resets:    newLimiter(resetPerHour, time.Hour),
		callbacks: newLimiter(callbackPerMin, time.Minute),
	}
}

func (s *accountAPI) register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", s.public(s.signUp))
	mux.HandleFunc("POST /api/v1/auth/login", s.public(s.login))
	mux.HandleFunc("GET /api/v1/plans", s.public(s.plansOnSale))
	mux.HandleFunc("GET /api/v1/webhooks/{channel}", s.callback)
	mux.HandleFunc("POST /api/v1/webhooks/{channel}", s.callback)

	mux.HandleFunc("GET /api/v1/auth/me", s.signedIn(s.me))
	mux.HandleFunc("POST /api/v1/auth/password", s.signedIn(s.changePassword))
	mux.HandleFunc("GET /api/v1/channels", s.signedIn(s.openChannels))
	mux.HandleFunc("GET /api/v1/user/subscription", s.signedIn(s.subscription))
	mux.HandleFunc("POST /api/v1/user/subscription/reset", s.signedIn(s.resetOwnLink))
	mux.HandleFunc("GET /api/v1/user/orders", s.signedIn(s.ownOrders))
	mux.HandleFunc("POST /api/v1/user/orders", s.signedIn(s.buy))
	mux.HandleFunc("POST /api/v1/user/autorenew/cancel", s.signedIn(s.cancelOwnRenew))

	s.registerAdmin(mux)
}

// adminOnly 用同一套会话保护运维接口（VPS 与节点部署），并限制请求体。
func (s *accountAPI) adminOnly(next http.Handler) http.Handler {
	next = http.MaxBytesHandler(next, maxOpsBody)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := s.session(r)
		switch {
		case err != nil:
			respond(w, r, nil, err)
		case !who.Admin:
			respondForbidden(w)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// handler 返回要放进 data 的值或一个错误；who 在公开接口里是零值。
type handler func(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error)

func (s *accountAPI) public(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := h(w, r, pay.Account{})
		respond(w, r, data, err)
	}
}

func (s *accountAPI) session(r *http.Request) (pay.Account, error) {
	token := ops.ExtractToken(r)
	if token == "" {
		return pay.Account{}, pay.ErrAuth
	}
	return s.pay.Session(r.Context(), token)
}

func (s *accountAPI) signedIn(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who, err := s.session(r)
		var data any
		if err == nil {
			data, err = h(w, r, who)
		}
		respond(w, r, data, err)
	}
}

func respond(w http.ResponseWriter, r *http.Request, data any, err error) {
	w.Header().Set("Cache-Control", "no-store")
	if err == nil {
		ops.WriteJSON(w, http.StatusOK, map[string]any{"code": 0, "data": data})
		return
	}
	status, code, msg := http.StatusInternalServerError, 1006, "internal error"
	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, errTooMany):
		status, code, msg = http.StatusTooManyRequests, 1003, err.Error()
	case errors.As(err, &tooBig):
		status, code, msg = http.StatusRequestEntityTooLarge, 1002, "request too large"
	case errors.Is(err, pay.ErrAuth):
		status, code, msg = http.StatusUnauthorized, 1003, "authentication failed"
	case errors.Is(err, pay.ErrInvalid), errors.Is(err, sub.ErrInvalidNodes):
		status, code, msg = http.StatusBadRequest, 1002, err.Error()
	case errors.Is(err, pay.ErrNotFound):
		status, code, msg = http.StatusNotFound, 1004, err.Error()
	case errors.Is(err, pay.ErrCancelPending):
		status, code, msg = http.StatusConflict, 1005, pay.ErrCancelPending.Error()
	case errors.Is(err, pay.ErrConflict):
		status, code, msg = http.StatusConflict, 1005, err.Error()
	default:
		log.Printf("[API] %s %s: %v", r.Method, r.Pattern, err)
	}
	ops.WriteJSON(w, status, map[string]any{"code": code, "message": msg})
}

// decode 读一个限长、不含未知字段的 JSON 对象。
func decode(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.Join(pay.ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return pay.ErrInvalid
	}
	return nil
}

type accountView struct {
	UID      string `json:"uid"`
	Username string `json:"username"`
	Admin    bool   `json:"admin"`
}

type sessionView struct {
	Token   string      `json:"token"`
	Account accountView `json:"account"`
}

func (s *accountAPI) newSession(r *http.Request, uid string) (any, error) {
	token, a, err := s.pay.NewSession(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	return viewSession(token, a), nil
}

func viewSession(token string, a pay.Account) sessionView {
	return sessionView{token, accountView{a.UID, a.Username, a.Admin}}
}

func (s *accountAPI) signUp(w http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	var in struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Phone    string `json:"phone"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	// 管理员在后台代建账号不受注册限速
	if who, err := s.session(r); (err != nil || !who.Admin) && !s.registers.add(clientKey(r), s.now()) {
		return nil, errTooMany
	}
	uid, err := s.pay.Register(r.Context(), pay.NewAccount{Username: in.Username, Email: in.Email, Phone: in.Phone, Password: in.Password})
	if err != nil {
		return nil, err
	}
	return s.newSession(r, uid)
}

func (s *accountAPI) login(w http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	now, from := s.now(), clientKey(r)
	if !s.logins.add(from, now) {
		return nil, errTooMany
	}
	if len(in.Username) > maxLogin {
		return nil, pay.ErrAuth
	}
	// 校验前先占一次名额、成功后清零：并发请求不能一起越过上限。
	key := from + "|" + strings.ToLower(strings.TrimSpace(in.Username))
	if !s.failures.add(key, now) {
		return nil, errTooMany
	}
	token, a, err := s.pay.Login(r.Context(), in.Username, in.Password)
	if err != nil {
		return nil, err
	}
	s.failures.reset(key)
	return viewSession(token, a), nil
}

func (s *accountAPI) me(_ http.ResponseWriter, _ *http.Request, who pay.Account) (any, error) {
	return accountView{who.UID, who.Username, who.Admin}, nil
}

func (s *accountAPI) changePassword(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	now, key := s.now(), "password|"+who.UID
	if !s.failures.add(key, now) {
		return nil, errTooMany
	}
	err := s.pay.ChangePassword(r.Context(), who.UID, in.Old, in.New)
	if errors.Is(err, pay.ErrAuth) {
		// 回 400 而不是 401：界面把 401 当作会话失效。
		return nil, errors.Join(pay.ErrInvalid, errors.New("old password is wrong"))
	}
	if err != nil {
		return nil, err
	}
	s.failures.reset(key)
	return s.newSession(r, who.UID)
}

// changeUsername 改管理员自己的用户名（要当前密码）。
func (s *accountAPI) changeUsername(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	now, key := s.now(), "password|"+who.UID // 与改密码共用猜密码的次数
	if !s.failures.add(key, now) {
		return nil, errTooMany
	}
	err := s.pay.ChangeUsername(r.Context(), who.UID, in.Password, in.Username)
	if errors.Is(err, pay.ErrAuth) {
		// 回 400 而不是 401：界面把 401 当作会话失效。
		return nil, errors.Join(pay.ErrInvalid, errors.New("password is wrong"))
	}
	if errors.Is(err, pay.ErrConflict) || errors.Is(err, pay.ErrInvalid) {
		s.failures.reset(key) // 密码已验对，重名或格式不合规不算猜密码
	}
	if err != nil {
		return nil, err
	}
	s.failures.reset(key)
	return s.newSession(r, who.UID)
}

type planView struct {
	Code         string `json:"code"`
	Name         string `json:"name"`
	Months       int    `json:"months"`
	Days         int    `json:"days"`
	TrafficLimit int64  `json:"traffic_limit"`
	MaxDevices   int    `json:"max_devices"`
	PriceCents   int64  `json:"price_cents"`
	Currency     string `json:"currency"`
	OnSale       bool   `json:"on_sale"`
	Sort         int    `json:"sort"`
}

func viewPlan(p pay.Plan) planView {
	return planView{p.Code, p.Name, p.Months, p.Days, p.TrafficLimit, p.MaxDevices, p.PriceCents, p.Currency, p.OnSale, p.Sort}
}

func (s *accountAPI) plans(r *http.Request, onSaleOnly bool) (any, error) {
	plans, err := s.pay.Plans(r.Context(), onSaleOnly)
	if err != nil {
		return nil, err
	}
	out := make([]planView, 0, len(plans))
	for _, p := range plans {
		out = append(out, viewPlan(p))
	}
	return out, nil
}

func (s *accountAPI) plansOnSale(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	return s.plans(r, true)
}

type channelView struct {
	Name      string `json:"name"`
	AutoRenew bool   `json:"auto_renew"`
}

func (s *accountAPI) openChannels(_ http.ResponseWriter, r *http.Request, _ pay.Account) (any, error) {
	list, err := s.pay.Channels(r.Context())
	if err != nil {
		return nil, err
	}
	out := []channelView{}
	for _, c := range list {
		if c.Enabled {
			out = append(out, channelView{c.Name, c.AutoRenew})
		}
	}
	return out, nil
}

type subscriptionView struct {
	PlanCode     string `json:"plan_code"`
	PlanName     string `json:"plan_name"`
	PaidUntil    int64  `json:"paid_until"` // 已付到期（UTC 秒），0 = 没有套餐
	TrafficLimit int64  `json:"traffic_limit"`
	MaxDevices   int    `json:"max_devices"`
	AutoRenew    string `json:"auto_renew"`
	URL          string `json:"url"`
}

func (s *accountAPI) subscription(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	p, err := s.pay.Profile(r.Context(), who.UID)
	if err != nil {
		return nil, err
	}
	link, err := s.dispatch.Link(r.Context(), who.UID)
	if err != nil {
		return nil, err
	}
	v := subscriptionView{PlanCode: p.PlanCode, PaidUntil: p.PaidUntil, TrafficLimit: p.TrafficLimit,
		MaxDevices: p.MaxDevices, AutoRenew: p.AutoRenew, URL: link.URL}
	plans, err := s.pay.Plans(r.Context(), false)
	if err != nil {
		return nil, err
	}
	for _, plan := range plans {
		if plan.Code == p.PlanCode {
			v.PlanName = plan.Name
		}
	}
	return v, nil
}

func (s *accountAPI) resetOwnLink(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	if !s.resets.add(who.UID, s.now()) {
		return nil, errTooMany
	}
	if err := s.dispatch.ResetLink(r.Context(), who.UID); err != nil {
		return nil, err
	}
	return s.subscription(w, r, who)
}

type orderView struct {
	No           string `json:"order_no"`
	UID          string `json:"uid"`
	PlanCode     string `json:"plan_code"`
	Months       int    `json:"months"`
	Days         int    `json:"days"`
	TrafficLimit int64  `json:"traffic_limit"`
	MaxDevices   int    `json:"max_devices"`
	AmountCents  int64  `json:"amount_cents"`
	Refunded     int64  `json:"refunded_cents"`
	Currency     string `json:"currency"`
	Channel      string `json:"channel"`
	AutoRenew    bool   `json:"auto_renew"`
	Renewal      bool   `json:"renewal"`
	Checkout     string `json:"checkout"` // 付款链接或说明
	ExpiresAt    int64  `json:"checkout_expires_at"`
	Status       string `json:"status"`
	CreatedAt    int64  `json:"created_at"`
}

func viewOrder(o pay.Order) orderView {
	return orderView{o.No, o.UID, o.PlanCode, o.Months, o.Days, o.TrafficLimit, o.MaxDevices, o.AmountCents, o.Refunded,
		o.Currency, o.Channel, o.AutoRenew, o.Renewal, o.CheckoutURL, o.ExpiresAt, o.Status, o.CreatedAt.Unix()}
}

func viewOrders(orders []pay.Order) []orderView {
	out := make([]orderView, 0, len(orders))
	for _, o := range orders {
		out = append(out, viewOrder(o))
	}
	return out
}

func (s *accountAPI) ownOrders(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	orders, err := s.pay.Orders(r.Context(), who.UID)
	if err != nil {
		return nil, err
	}
	return viewOrders(orders), nil
}

func (s *accountAPI) buy(w http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	var in struct {
		Plan      string `json:"plan_code"`
		Channel   string `json:"channel"`
		AutoRenew bool   `json:"auto_renew"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	o, err := s.pay.Buy(r.Context(), who.UID, in.Plan, in.Channel, in.AutoRenew)
	if err != nil {
		return nil, err
	}
	return viewOrder(o), nil
}

// cancelling 把“本地已生效、渠道侧取消待重试”报成成功：停止续费与停用已经起作用。
func cancelling(err error) (any, error) {
	if errors.Is(err, pay.ErrCancelPending) {
		log.Printf("[PAY] %v", err)
		return map[string]string{"auto_renew": "cancel_pending"}, nil
	}
	return nil, err
}

func (s *accountAPI) cancelOwnRenew(_ http.ResponseWriter, r *http.Request, who pay.Account) (any, error) {
	return cancelling(s.pay.CancelAutoRenew(r.Context(), who.UID))
}

// callback 是渠道回调：不带会话，真伪由渠道模块验签。应答内容按渠道要求原样回给它。
func (s *accountAPI) callback(w http.ResponseWriter, r *http.Request) {
	if !s.callbacks.add(clientKey(r), s.now()) {
		respond(w, r, nil, errTooMany)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		respond(w, r, nil, err)
		return
	}
	name := r.PathValue("channel")
	resp, err := s.pay.HandleCallback(r.Context(), name, pay.Request{
		Method: r.Method, Query: r.URL.Query(), Header: r.Header, Body: body})
	if err != nil {
		log.Printf("[PAY] callback %s: %v", strconv.Quote(name), err)
		respond(w, r, nil, err) // 非 2xx：让渠道重试
		return
	}
	if resp.Status == 0 {
		resp.Status = http.StatusOK
	}
	w.WriteHeader(resp.Status)
	if _, err := w.Write(resp.Body); err != nil {
		log.Printf("[PAY] callback %s: write reply: %v", strconv.Quote(name), err)
	}
}
