// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 收付款模块第四轮修复（Opus 审核 tmp/review-pay-2026-12-03.md 的 M1–M6、S1/S3/S4/S5）的回归测试。
// 载荷一律取官方样例原文（见各常量上的出处），只做注释里写明的替换：
//   - 币种 EUR→USD：平台订单币种是 USD，币种不一致会被正确地拦成人工核对，测不到要测的逻辑；
//   - 本地订单号：Creem 样例按 request_id（"my-request-id"）对单，本地订单直接用这个号；
//     LemonSqueezy 样例的 custom_data 换成下单时传出的 order_no；
//   - 事件号、交易号、订单号、金额、状态按用例需要替换，替换处都写在调用旁。
//
// 本文件只用第三轮已有的符号，可在改前代码上编译运行（用到新符号的用例在 pay_fix4_unit_test.go）。
package sub

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// creemSampleCheckoutCompleted 原文出自 creem-sdk packages/docs/code/webhooks.mdx:228-314（checkout.completed）。
const creemSampleCheckoutCompleted = `{
    "id": "evt_5WHHcZPv7VS0YUsberIuOz",
    "eventType": "checkout.completed",
    "created_at": 1728734325927,
    "object": {
      "id": "ch_4l0N34kxo16AhRKUHFUuXr",
      "object": "checkout",
      "request_id": "my-request-id",
      "order": {
        "id": "ord_4aDwWXjMLpes4Kj4XqNnUA",
        "customer": "cust_1OcIK1GEuVvXZwD19tjq2z",
        "product": "prod_d1AY2Sadk9YAvLI0pj97f",
        "amount": 1000,
        "currency": "EUR",
        "status": "paid",
        "type": "recurring",
        "created_at": "2024-10-12T11:58:33.097Z",
        "updated_at": "2024-10-12T11:58:33.097Z",
        "mode": "local"
      },
      "product": {
        "id": "prod_d1AY2Sadk9YAvLI0pj97f",
        "name": "Monthly",
        "description": "Monthly",
        "image_url": null,
        "price": 1000,
        "currency": "EUR",
        "billing_type": "recurring",
        "billing_period": "every-month",
        "status": "active",
        "tax_mode": "exclusive",
        "tax_category": "saas",
        "default_success_url": "",
        "created_at": "2024-10-11T11:50:00.182Z",
        "updated_at": "2024-10-11T11:50:00.182Z",
        "mode": "local"
      },
      "customer": {
        "id": "cust_1OcIK1GEuVvXZwD19tjq2z",
        "object": "customer",
        "email": "customer@emaildomain",
        "name": "Tester Test",
        "country": "NL",
        "created_at": "2024-10-11T09:16:48.557Z",
        "updated_at": "2024-10-11T09:16:48.557Z",
        "mode": "local"
      },
      "subscription": {
        "id": "sub_6pC2lNB6joCRQIZ1aMrTpi",
        "object": "subscription",
        "product": "prod_d1AY2Sadk9YAvLI0pj97f",
        "customer": "cust_1OcIK1GEuVvXZwD19tjq2z",
        "collection_method": "charge_automatically",
        "status": "active",
        "canceled_at": null,
        "created_at": "2024-10-12T11:58:45.425Z",
        "updated_at": "2024-10-12T11:58:45.425Z",
        "metadata": {
          "custom_data": "mycustom data",
          "internal_customer_id": "internal_customer_id"
        },
        "mode": "local"
      },
      "license_keys": [
        {
          "id": "lk_2wMk1RtYqPnZ7bVxCdEfGh",
          "object": "license",
          "product_id": "prod_d1AY2Sadk9YAvLI0pj97f",
          "key": "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY",
          "status": "inactive",
          "activation": 0,
          "activation_limit": 1,
          "expires_at": null,
          "created_at": "2024-10-12T11:58:33.097Z",
          "instance": null,
          "mode": "local"
        }
      ],
      "custom_fields": [],
      "status": "completed",
      "metadata": {
        "custom_data": "mycustom data",
        "internal_customer_id": "internal_customer_id"
      },
      "mode": "local"
    }
}`

// creemSampleSubscriptionPaid 原文出自 webhooks.mdx:418-468（subscription.paid）：只有 last_transaction_id，
// 没有展开的 last_transaction，metadata 里也没有本地订单号。
const creemSampleSubscriptionPaid = `{
    "id": "evt_21mO1jWmU2QHe7u2oFV7y1",
    "eventType": "subscription.paid",
    "created_at": 1728734327355,
    "object": {
      "id": "sub_6pC2lNB6joCRQIZ1aMrTpi",
      "object": "subscription",
      "product": {
        "id": "prod_d1AY2Sadk9YAvLI0pj97f",
        "name": "Monthly",
        "description": "Monthly",
        "image_url": null,
        "price": 1000,
        "currency": "EUR",
        "billing_type": "recurring",
        "billing_period": "every-month",
        "status": "active",
        "tax_mode": "exclusive",
        "tax_category": "saas",
        "default_success_url": "",
        "created_at": "2024-10-11T11:50:00.182Z",
        "updated_at": "2024-10-11T11:50:00.182Z",
        "mode": "local"
      },
      "customer": {
        "id": "cust_1OcIK1GEuVvXZwD19tjq2z",
        "object": "customer",
        "email": "customer@emaildomain",
        "name": "Tester Test",
        "country": "NL",
        "created_at": "2024-10-11T09:16:48.557Z",
        "updated_at": "2024-10-11T09:16:48.557Z",
        "mode": "local"
      },
      "collection_method": "charge_automatically",
      "status": "active",
      "last_transaction_id": "tran_5yMaWzAl3jxuGJMCOrYWwk",
      "last_transaction_date": "2024-10-12T11:58:47.109Z",
      "next_transaction_date": "2024-11-12T11:58:38.000Z",
      "current_period_start_date": "2024-10-12T11:58:38.000Z",
      "current_period_end_date": "2024-11-12T11:58:38.000Z",
      "canceled_at": null,
      "created_at": "2024-10-12T11:58:45.425Z",
      "updated_at": "2024-10-12T11:58:45.425Z",
      "metadata": {
        "custom_data": "mycustom data",
        "internal_customer_id": "internal_customer_id"
      },
      "mode": "local"
    }
}`

// creemSampleRefundCreated 原文出自 webhooks.mdx:779-866（refund.created）：refund_amount 1210 是含税实付口径，
// transaction.amount 1000 为不含税金额、amount_paid 1210；transaction.order 是首单的提供方订单。
const creemSampleRefundCreated = `{
  "id": "evt_61eTsJHUgInFw2BQKhTiPV",
  "eventType": "refund.created",
  "created_at": 1728734351631,
  "object": {
    "id": "ref_3DB9NQFvk18TJwSqd0N6bd",
    "object": "refund",
    "status": "succeeded",
    "refund_amount": 1210,
    "refund_currency": "EUR",
    "reason": "requested_by_customer",
    "transaction": {
      "id": "tran_5yMaWzAl3jxuGJMCOrYWwk",
      "object": "transaction",
      "amount": 1000,
      "amount_paid": 1210,
      "currency": "EUR",
      "type": "invoice",
      "tax_country": "NL",
      "tax_amount": 210,
      "status": "refunded",
      "refunded_amount": 1210,
      "order": "ord_4aDwWXjMLpes4Kj4XqNnUA",
      "subscription": "sub_6pC2lNB6joCRQIZ1aMrTpi",
      "description": "Subscription payment",
      "period_start": 1728734318000,
      "period_end": 1731412718000,
      "created_at": 1728734327109,
      "mode": "local"
    },
    "subscription": {
      "id": "sub_6pC2lNB6joCRQIZ1aMrTpi",
      "object": "subscription",
      "product": "prod_d1AY2Sadk9YAvLI0pj97f",
      "customer": "cust_1OcIK1GEuVvXZwD19tjq2z",
      "collection_method": "charge_automatically",
      "status": "canceled",
      "last_transaction_id": "tran_5yMaWzAl3jxuGJMCOrYWwk",
      "last_transaction_date": "2024-10-12T11:58:47.109Z",
      "current_period_start_date": "2024-10-12T11:58:38.000Z",
      "current_period_end_date": "2024-11-12T11:58:38.000Z",
      "canceled_at": "2024-10-12T11:58:57.813Z",
      "created_at": "2024-10-12T11:58:45.425Z",
      "updated_at": "2024-10-12T11:58:57.827Z",
      "metadata": {
        "custom_data": "mycustom data",
        "internal_customer_id": "internal_customer_id"
      },
      "mode": "local"
    },
    "checkout": {
      "id": "ch_4l0N34kxo16AhRKUHFUuXr",
      "object": "checkout",
      "request_id": "my-request-id",
      "custom_fields": [],
      "status": "completed",
      "metadata": {
        "custom_data": "mycustom data",
        "internal_customer_id": "internal_customer_id"
      },
      "mode": "local"
    },
    "order": {
      "id": "ord_4aDwWXjMLpes4Kj4XqNnUA",
      "customer": "cust_1OcIK1GEuVvXZwD19tjq2z",
      "product": "prod_d1AY2Sadk9YAvLI0pj97f",
      "amount": 1000,
      "currency": "EUR",
      "status": "paid",
      "type": "recurring",
      "created_at": "2024-10-12T11:58:33.097Z",
      "updated_at": "2024-10-12T11:58:33.097Z",
      "mode": "local"
    },
    "customer": {
      "id": "cust_1OcIK1GEuVvXZwD19tjq2z",
      "object": "customer",
      "email": "customer@emaildomain",
      "name": "Tester Test",
      "country": "NL",
      "created_at": "2024-10-11T09:16:48.557Z",
      "updated_at": "2024-10-11T09:16:48.557Z",
      "mode": "local"
    },
    "created_at": 1728734351525,
    "mode": "local"
  }
}`

// creemSampleTransaction 是 GET /v1/transactions 的应答（openapi.json getTransactionById → TransactionEntity），
// 原文取自上面退款样例里的 transaction 对象（webhooks.mdx:790-808，同一笔交易）；用作应答时把
// status "refunded" 换成 "paid"、refunded_amount 换成 0（查询时这笔交易尚未退款）。
const creemSampleTransaction = `{
      "id": "tran_5yMaWzAl3jxuGJMCOrYWwk",
      "object": "transaction",
      "amount": 1000,
      "amount_paid": 1210,
      "currency": "EUR",
      "type": "invoice",
      "tax_country": "NL",
      "tax_amount": 210,
      "status": "refunded",
      "refunded_amount": 1210,
      "order": "ord_4aDwWXjMLpes4Kj4XqNnUA",
      "subscription": "sub_6pC2lNB6joCRQIZ1aMrTpi",
      "description": "Subscription payment",
      "period_start": 1728734318000,
      "period_end": 1731412718000,
      "created_at": 1728734327109,
      "mode": "local"
    }`

// lsSampleOrderCreated 原文出自 lemonsqueezy-go internal/stubs/webhook.go:6-103（WebhookRequestOrderCreated）。
const lsSampleOrderCreated = `{
  "meta": {
    "event_name": "order_created",
	"custom_data": {
      "customer_id": 25
    }
  },
  "data": {
    "type": "orders",
    "id": "1",
    "attributes": {
      "store_id": 1,
      "customer_id": 1,
      "identifier": "89b36d62-4f5c-4353-853f-0c769d0535c8",
      "order_number": 1,
      "user_name": "Dan R",
      "user_email": "dan@lemonsqueezy.com",
      "currency": "EUR",
      "currency_rate": "1.08405",
      "subtotal": 1499,
      "discount_total": 0,
      "tax": 359,
      "total": 1859,
      "subtotal_usd": 1626,
      "discount_total_usd": 0,
      "tax_usd": 390,
      "total_usd": 2016,
      "tax_name": "ALV",
      "tax_rate": "24.00",
      "status": "paid",
      "status_formatted": "Paid",
      "refunded": null,
      "refunded_at": null,
      "subtotal_formatted": "€14.99",
      "discount_total_formatted": "€0.00",
      "tax_formatted": "€3.59",
      "total_formatted": "€18.59",
      "first_order_item": {
        "order_id": 1,
        "product_id": 1,
        "variant_id": 1,
        "product_name": "Product One",
        "variant_name": "Default",
        "price": 1500,
        "created_at": "2023-01-17T12:26:23.000000Z",
        "updated_at": "2023-01-17T12:26:23.000000Z",
        "test_mode": false
      },
      "urls": {
        "receipt": "https://app.lemonsqueezy.com/my-orders/89b36d62-4f5c-4353-853f-0c769d0535c8?signature=8847fff02e1bfb0c7c43ff1cdf1b1657a8eed2029413692663b86859208c9f42"
      },
      "created_at": "2023-01-17T12:26:23.000000Z",
      "updated_at": "2023-01-17T12:26:23.000000Z",
      "test_mode": false
    },
    "relationships": {
      "store": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/orders/1/store",
          "self": "https://api.lemonsqueezy.com/v1/orders/1/relationships/store"
        }
      },
      "customer": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/orders/1/customer",
          "self": "https://api.lemonsqueezy.com/v1/orders/1/relationships/customer"
        }
      },
      "order-items": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/orders/1/order-items",
          "self": "https://api.lemonsqueezy.com/v1/orders/1/relationships/order-items"
        }
      },
      "subscriptions": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/orders/1/subscriptions",
          "self": "https://api.lemonsqueezy.com/v1/orders/1/relationships/subscriptions"
        }
      },
      "license-keys": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/orders/1/license-keys",
          "self": "https://api.lemonsqueezy.com/v1/orders/1/relationships/license-keys"
        }
      },
      "discount-redemptions": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/orders/1/discount-redemptions",
          "self": "https://api.lemonsqueezy.com/v1/orders/1/relationships/discount-redemptions"
        }
      }
    },
    "links": {
      "self": "https://api.lemonsqueezy.com/v1/orders/1"
    }
  }
}`

// lsSampleSubscriptionInvoice 原文出自 lemonsqueezy-go internal/stubs/subscription_invoice.go:6-65
// （SubscriptionInvoiceGetResponse）。仓库里没有发票 webhook 样例；webhook 的 data 与 API 应答的 data 是同一对象，
// 用作回调时在顶层补上 meta（event_name 与 custom_data），见 lsInvoiceWebhook。
const lsSampleSubscriptionInvoice = `{
  "jsonapi": {
    "version": "1.0"
  },
  "links": {
    "self": "https://api.lemonsqueezy.com/v1/subscription-invoices/1"
  },
  "data": {
    "type": "subscription-invoices",
    "id": "1",
    "attributes": {
      "store_id": 1,
      "subscription_id": 1,
      "billing_reason": "initial",
      "card_brand": "visa",
      "card_last_four": "4242",
      "currency": "USD",
      "currency_rate": "1.00000000",
      "subtotal": 999,
      "discount_total": 0,
      "tax": 0,
      "total": 999,
      "subtotal_usd": 999,
      "discount_total_usd": 0,
      "tax_usd": 0,
      "total_usd": 999,
      "status": "paid",
      "status_formatted": "Paid",
      "refunded": false,
      "refunded_at": null,
      "subtotal_formatted": "$9.99",
      "discount_total_formatted": "$0.00",
      "tax_formatted": "$0.00",
      "total_formatted": "$9.99",
      "urls": {
        "invoice_url": "https://app.lemonsqueezy.com/my-orders/.../subscription-invoice/..."
      },
      "created_at": "2023-01-18T12:16:24.000000Z",
      "updated_at": "2023-01-18T12:16:24.000000Z",
      "test_mode": false
    },
    "relationships": {
      "store": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/subscription-invoices/1/store",
          "self": "https://api.lemonsqueezy.com/v1/subscription-invoices/1/relationships/store"
        }
      },
      "subscription": {
        "links": {
          "related": "https://api.lemonsqueezy.com/v1/subscription-invoices/1/subscription",
          "self": "https://api.lemonsqueezy.com/v1/subscription-invoices/1/relationships/subscription"
        }
      }
    },
    "links": {
      "self": "https://api.lemonsqueezy.com/v1/subscription-invoices/1"
    }
  }
}`

// pf4CreemOrderNo 是 Creem 样例 request_id 的原值：本地订单直接用它作订单号。
const pf4CreemOrderNo = "my-request-id"

// sample 对官方样例做成对替换（old, new, ...）；Creem 样例一律先把 EUR 换成 USD。
func sample(raw string, pairs ...string) string {
	return strings.NewReplacer(pairs...).Replace(raw)
}

func creemSample(raw string, pairs ...string) string {
	return sample(sample(raw, `"EUR"`, `"USD"`), pairs...)
}

// lsOrderWebhook 是 LemonSqueezy order 样例：custom_data 换成本地订单号、币种换成 USD，再做额外替换。
func lsOrderWebhook(orderNo string, pairs ...string) string {
	body := sample(lsSampleOrderCreated, `"customer_id": 25`, `"order_no": "`+orderNo+`"`, `"currency": "EUR"`, `"currency": "USD"`)
	return sample(body, pairs...)
}

// lsInvoiceWebhook 把发票样例包成回调：补 meta（事件名与本地订单号），再做额外替换。
func lsInvoiceWebhook(event, orderNo string, pairs ...string) string {
	meta := `{"meta":{"event_name":"` + event + `","custom_data":{"order_no":"` + orderNo + `"}},`
	return sample(strings.Replace(lsSampleSubscriptionInvoice, "{", meta, 1), pairs...)
}

// creemTxAPI 模拟 Creem GET /v1/transactions：按交易号返回 txs 里的应答，fail>0 时先返回 500。
type creemTxAPI struct {
	mu   sync.Mutex
	txs  map[string]string
	fail atomic.Int32
	hits atomic.Int32
}

func (a *creemTxAPI) set(id, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.txs[id] = body
}

// installCreemTxAPI 配置 creem 通道并把网关的 API 地址指向模拟服务（带 API 密钥，签名密钥同 configureCreem）。
func (e *s2Env) installCreemTxAPI() *creemTxAPI {
	e.configureCreem()
	api := &creemTxAPI{txs: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/transactions" || r.Header.Get("x-api-key") != "pf4_key" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if api.fail.Add(-1) >= 0 {
			http.Error(w, "upstream down", http.StatusInternalServerError)
			return
		}
		api.mu.Lock()
		body, ok := api.txs[r.URL.Query().Get("transaction_id")]
		api.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	e.t.Cleanup(srv.Close)
	gw := NewCreemGateway("pf4_key", s2Secret, false, nil)
	gw.baseURL = srv.URL
	e.reg.mu.Lock()
	e.reg.gateways["creem"] = gw
	e.reg.mu.Unlock()
	return api
}

// paidTx 是查询应答：交易样例的未退款形态（见 creemSampleTransaction 的说明），可再换交易号与订单号。
func paidTx(id, order string) string {
	return creemSample(creemSampleTransaction, `"status": "refunded"`, `"status": "paid"`, `"refunded_amount": 1210`, `"refunded_amount": 0`,
		"tran_5yMaWzAl3jxuGJMCOrYWwk", id, "ord_4aDwWXjMLpes4Kj4XqNnUA", order)
}

// renewalPaid 是续费那一期的 subscription.paid：样例换事件号与交易号。
func renewalPaid(eventID, txID string) string {
	return creemSample(creemSampleSubscriptionPaid, "evt_21mO1jWmU2QHe7u2oFV7y1", eventID, "tran_5yMaWzAl3jxuGJMCOrYWwk", txID)
}

// lastEventStatus 返回最近一条支付事件的状态。
func (e *s2Env) lastEventStatus() string {
	e.t.Helper()
	var st string
	if err := e.payDB.db.QueryRow(`SELECT status FROM payment_events ORDER BY id DESC LIMIT 1`).Scan(&st); err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *s2Env) incomeAmount(orderNo string) int64 {
	e.t.Helper()
	var n int64
	if err := e.payDB.db.QueryRow(`SELECT amount_cents FROM income WHERE order_no = ?`, orderNo).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// creemFirstOrder 建本地订单并投递官方 checkout.completed 样例，断言开通一个周期。
func (e *s2Env) creemFirstOrder(user string) *User {
	e.t.Helper()
	u, _ := e.user(user, false)
	e.newOrder(pf4CreemOrderNo, u.ID, 1, 1000)
	if rec := e.webhook(creemSample(creemSampleCheckoutCompleted)); rec.Code != http.StatusOK {
		e.t.Fatalf("checkout.completed sample: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(pf4CreemOrderNo); st != "completed" {
		e.t.Fatalf("checkout.completed sample must complete the order, got %s", st)
	}
	e.assertMonthsAhead(u.ID, 1, "first order")
	return u
}

// ---- M1：subscription.paid 只有 last_transaction_id 时查询交易 ----

// 官方 subscription.paid 样例（首期，交易属于首单的提供方订单）不再续期；续费那一期（另一笔交易、另一个订单）
// 按查询到的实付额续期一个周期。样例 metadata 没有本地订单号，靠 checkout.completed 记下的订阅号对单。
func TestPayFix4_Creem_SubscriptionPaidFetchesTransaction(t *testing.T) {
	e := newS2Env(t)
	api := e.installCreemTxAPI()
	api.set("tran_5yMaWzAl3jxuGJMCOrYWwk", paidTx("tran_5yMaWzAl3jxuGJMCOrYWwk", "ord_4aDwWXjMLpes4Kj4XqNnUA"))
	api.set("tran_pf4_R2", paidTx("tran_pf4_R2", "ord_pf4_R2"))
	u := e.creemFirstOrder("pf4_m1")

	if rec := e.webhook(creemSample(creemSampleSubscriptionPaid)); rec.Code != http.StatusOK {
		t.Fatalf("first-period subscription.paid sample: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 1, "first-period subscription.paid must not extend again")

	if rec := e.webhook(renewalPaid("evt_pf4_m1_r2", "tran_pf4_R2")); rec.Code != http.StatusOK {
		t.Fatalf("renewal subscription.paid: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "renewal transaction fetched from the API must extend one period")
	if in := e.ledgerSum("IN"); in != 2000 {
		t.Fatalf("IN=%d, want 2000 (first order + renewal)", in)
	}
	if api.hits.Load() < 2 {
		t.Fatalf("transactions API must be queried for subscription.paid without last_transaction, hits=%d", api.hits.Load())
	}
}

// 交易查询失败：回调 5xx 让 Creem 重投，不能当作“没有金额”处理掉；恢复后重投正常续期。
func TestPayFix4_Creem_TransactionLookupFailureRetried(t *testing.T) {
	e := newS2Env(t)
	api := e.installCreemTxAPI()
	api.set("tran_pf4_R2", paidTx("tran_pf4_R2", "ord_pf4_R2"))
	u := e.creemFirstOrder("pf4_m1f")

	api.fail.Store(1)
	body := renewalPaid("evt_pf4_m1f_r2", "tran_pf4_R2")
	if rec := e.webhook(body); rec.Code < 500 {
		t.Fatalf("lookup failure must return 5xx for redelivery, got %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 1, "failed lookup")
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("redelivery: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "redelivered renewal after the API recovered")
}

// ---- M2：按交易所属的提供方订单判断首期 ----

// 续费那一期的 subscription.paid 先于首期的 subscription.paid 到达（首单尚未认领任何交易）：
// 以前按“首单还没认领交易”把它当首期吞掉，少续一期；现在交易的订单不是首单的订单，按续费续期。
// 迟到的首期事件（交易属于首单的订单）不再续期。
func TestPayFix4_Creem_FirstPeriodJudgedByOrder(t *testing.T) {
	e := newS2Env(t)
	api := e.installCreemTxAPI()
	api.set("tran_5yMaWzAl3jxuGJMCOrYWwk", paidTx("tran_5yMaWzAl3jxuGJMCOrYWwk", "ord_4aDwWXjMLpes4Kj4XqNnUA"))
	api.set("tran_pf4_R2", paidTx("tran_pf4_R2", "ord_pf4_R2"))
	u := e.creemFirstOrder("pf4_m2")

	if rec := e.webhook(renewalPaid("evt_pf4_m2_r2", "tran_pf4_R2")); rec.Code != http.StatusOK {
		t.Fatalf("renewal: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "renewal arriving before the first-period event")
	if rec := e.webhook(creemSample(creemSampleSubscriptionPaid)); rec.Code != http.StatusOK {
		t.Fatalf("late first-period event: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "late first-period event must not extend")
	if in := e.ledgerSum("IN"); in != 2000 {
		t.Fatalf("IN=%d, want 2000", in)
	}
}

// ---- M3：Creem 退款额按 amount/amount_paid 折算 ----

// 样例退款额 1210 是含税额；本地订单是不含税的 1000。半额退款（605）折算为 500，订单与订阅保留；
// 再退 605 累计到 1000 才是全额退款。
func TestPayFix4_Creem_RefundScaledByAmountPaid(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u := e.creemFirstOrder("pf4_m3")

	// 替换：refund_amount 与交易累计退款额 1210→605（部分退款），交易状态 refunded→partialRefund（openapi TransactionStatus）
	half := creemSample(creemSampleRefundCreated, `"refund_amount": 1210`, `"refund_amount": 605`,
		`"refunded_amount": 1210`, `"refunded_amount": 605`, `"status": "refunded"`, `"status": "partialRefund"`)
	if rec := e.webhook(half); rec.Code != http.StatusOK {
		t.Fatalf("partial refund: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(pf4CreemOrderNo), e.incomeStatus(pf4CreemOrderNo); got != 500 || st != "completed" {
		t.Fatalf("refund 605 of paid 1210 must book 500 of 1000 and keep the order: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 1 {
		t.Fatalf("partial refund must keep the subscription, %d active", n)
	}
	// 第二次退款：另换事件号与退款号
	rest := sample(half, "evt_61eTsJHUgInFw2BQKhTiPV", "evt_pf4_m3_2", "ref_3DB9NQFvk18TJwSqd0N6bd", "ref_pf4_m3_2")
	if rec := e.webhook(rest); rec.Code != http.StatusOK {
		t.Fatalf("second refund: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(pf4CreemOrderNo), e.incomeStatus(pf4CreemOrderNo); got != 1000 || st != "refunded" {
		t.Fatalf("refunds reaching the paid amount must refund the order: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("full refund must revoke, %d active", n)
	}
}

// ---- S4：Creem 退款 status=pending 不记账、不吊销 ----

func TestPayFix4_Creem_PendingRefundNotRevoked(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u := e.creemFirstOrder("pf4_s4")
	// 替换：退款状态 succeeded→pending（openapi RefundStatus 的非终态）
	rec := e.webhook(creemSample(creemSampleRefundCreated, `"status": "succeeded"`, `"status": "pending"`))
	if rec.Code != http.StatusOK {
		t.Fatalf("pending refund: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(pf4CreemOrderNo), e.incomeStatus(pf4CreemOrderNo); got != 0 || st != "completed" {
		t.Fatalf("pending refund must not be booked: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 1 {
		t.Fatalf("pending refund must not revoke, %d active", n)
	}
	if st := e.lastEventStatus(); st != paymentEventManualReview {
		t.Fatalf("pending refund must go to manual review, event status %q", st)
	}
}

// ---- M5：对不上订单的付款告警并转人工 ----

func TestPayFix4_UnmatchedPaymentManualReview(t *testing.T) {
	e := newS2Env(t)
	api := e.installCreemTxAPI()
	api.set("tran_5yMaWzAl3jxuGJMCOrYWwk", paidTx("tran_5yMaWzAl3jxuGJMCOrYWwk", "ord_4aDwWXjMLpes4Kj4XqNnUA"))

	buf := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	defer log.SetOutput(prev)

	// 本地没有 my-request-id 这个订单
	if rec := e.webhook(creemSample(creemSampleCheckoutCompleted)); rec.Code != http.StatusOK {
		t.Fatalf("unmatched checkout.completed: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.lastEventStatus(); st != paymentEventManualReview {
		t.Fatalf("payment for an unknown order must go to manual review, event status %q", st)
	}
	// 订阅号也对不上：样例 metadata 没有订单号
	if rec := e.webhook(creemSample(creemSampleSubscriptionPaid)); rec.Code != http.StatusOK {
		t.Fatalf("unmatched subscription.paid: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.lastEventStatus(); st != paymentEventManualReview {
		t.Fatalf("payment without an order must go to manual review, event status %q", st)
	}
	if n := strings.Count(buf.String(), "[PAY_EVENT_ALERT]"); n < 2 {
		t.Fatalf("each unmatched payment must raise an alert, got %d:\n%s", n, buf.String())
	}
}

// ---- M4：LemonSqueezy 全额退款以 status 为准 ----

// 部分退款后 LemonSqueezy 也会把 refunded 置为 true；status 是 partial_refund 时不得当成全额退款吊销。
func TestPayFix4_LS_PartialRefundWithRefundedFlag(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf4_m4", false)
	const ord = "ORD-PF4-M4"
	e.newLSOrder(ord, u.ID, 1499)
	if rec := e.lsWebhook(lsOrderWebhook(ord), ""); rec.Code != http.StatusOK || e.incomeStatus(ord) != "completed" {
		t.Fatalf("order_created sample: %d %s", rec.Code, rec.Body.String())
	}
	// 替换：事件名 order_refunded、status paid→partial_refund、refunded null→true 并补累计退款额 930（含税口径）
	refund := lsOrderWebhook(ord, `"event_name": "order_created"`, `"event_name": "order_refunded"`,
		`"status": "paid"`, `"status": "partial_refund"`, `"refunded": null`, `"refunded": true, "refunded_amount": 930`)
	if rec := e.lsWebhook(refund, ""); rec.Code != http.StatusOK {
		t.Fatalf("partial refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("partial_refund with refunded=true must not refund the whole order, got %s", st)
	}
	if got := e.refundedCents(ord); got <= 0 || got >= 1499 {
		t.Fatalf("partial refund must book a partial amount, got %d", got)
	}
	if n := e.activeSubs(u.ID); n != 1 {
		t.Fatalf("partial refund must keep the subscription, %d active", n)
	}
}

// ---- M6：履约按订单号幂等；S1：续费入账金额取事件实付额 ----

// updateFailStore 在 UpdateUser 上注入失败：续期/开通已写入、SetIncomeSubID 之前失败，留给对账重试。
type updateFailStore struct {
	UserStore
	failUpdate atomic.Int32
}

func (f *updateFailStore) UpdateUser(id uint64, p UpdateUserParams) error {
	if f.failUpdate.Add(-1) >= 0 {
		return errInjectedUpdate
	}
	return f.UserStore.UpdateUser(id, p)
}

var errInjectedUpdate = errors.New("injected update failure")

// 续费履约在续期之后失败：对账重试不得再续一期；续费入账金额是发票实付额（1799），不是首单金额（1499）。
func TestPayFix4_LS_RenewalRetryDoesNotRenewTwice(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	fs := &updateFailStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf4_m6", false)
	const ord = "ORD-PF4-M6"
	e.newLSOrder(ord, u.ID, 1499)
	if rec := e.lsWebhook(lsOrderWebhook(ord), ""); rec.Code != http.StatusOK {
		t.Fatalf("order_created sample: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 1, "first order")

	fs.failUpdate.Store(1)
	// 替换：billing_reason initial→renewal（续费发票）；subtotal/total 999→1799（首单有折扣、续费按原价，
	// 续费额低于首单额会被正确地转人工，测不到入账金额）
	renewal := lsInvoiceWebhook("subscription_payment_success", ord, `"billing_reason": "initial"`, `"billing_reason": "renewal"`,
		`"subtotal": 999`, `"subtotal": 1799`, `"total": 999`, `"total": 1799`)
	if rec := e.lsWebhook(renewal, ""); rec.Code < 500 {
		t.Fatalf("fulfillment failure must surface as 5xx, got %d %s", rec.Code, rec.Body.String())
	}
	for i := 0; i < 2; i++ {
		if _, err := e.wh.ReconcileUnfulfilledOrders(); err != nil {
			t.Fatal(err)
		}
	}
	e.assertMonthsAhead(u.ID, 2, "renewal retried by reconcile must extend exactly once")
	if in := e.ledgerSum("IN"); in != 1499+1799 {
		t.Fatalf("renewal must be booked at the invoice amount: IN=%d, want %d", in, 1499+1799)
	}
	if amt := e.incomeAmount(ord + "-R-1"); amt != 1799 {
		t.Fatalf("renewal income amount %d, want 1799", amt)
	}
}

// 首单开通后、记录 sub_id 前失败：对账重试不得把刚开的订阅再续一期。
func TestPayFix4_CreateRetryDoesNotRenew(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	fs := &updateFailStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf4_m6c", false)
	e.newOrder(pf4CreemOrderNo, u.ID, 1, 1000)
	fs.failUpdate.Store(1)
	if rec := e.webhook(creemSample(creemSampleCheckoutCompleted)); rec.Code < 500 {
		t.Fatalf("fulfillment failure must surface as 5xx, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := e.wh.ReconcileUnfulfilledOrders(); err != nil {
		t.Fatal(err)
	}
	subs, err := e.aeroDB.ListSubscriptions(u.ID)
	if err != nil || len(subs) != 1 {
		t.Fatalf("want exactly 1 subscription, got %d (%v)", len(subs), err)
	}
	e.assertMonthsAhead(u.ID, 1, "first order retried by reconcile")
}

// ---- S3：首单已退款后的新一期、非周期扣款转人工 ----

func TestPayFix4_RefundedBaseAndNonPeriodChargeManualReview(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf4_s3", false)
	const ord = "ORD-PF4-S3"
	e.newLSOrder(ord, u.ID, 1499)
	e.lsWebhook(lsOrderWebhook(ord), "")
	// 替换：全额退款（status refunded、refunded true、累计退款额等于 total 1859）
	full := lsOrderWebhook(ord, `"event_name": "order_created"`, `"event_name": "order_refunded"`,
		`"status": "paid"`, `"status": "refunded"`, `"refunded": null`, `"refunded": true, "refunded_amount": 1859`)
	e.lsWebhook(full, "")
	if st := e.incomeStatus(ord); st != "refunded" {
		t.Fatalf("full refund: %s", st)
	}
	// 替换同上一个用例：续费发票、金额 1799（不低于首单，排除“续费额偏低”这一条转人工的原因）
	renewal := lsInvoiceWebhook("subscription_payment_success", ord, `"billing_reason": "initial"`, `"billing_reason": "renewal"`,
		`"subtotal": 999`, `"subtotal": 1799`, `"total": 999`, `"total": 1799`)
	if rec := e.lsWebhook(renewal, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "manual_review") {
		t.Fatalf("new period on a refunded order must go to manual review: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.lastEventStatus(); st != paymentEventManualReview {
		t.Fatalf("event status %q, want manual_review", st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("payment on a refunded order must not reopen service, %d active", n)
	}

	// 非周期扣款（billing_reason 不是 initial/renewal，例如改套餐补差）
	const ord2 = "ORD-PF4-S3B"
	u2, _ := e.user("pf4_s3b", false)
	e.newLSOrder(ord2, u2.ID, 1499)
	e.lsWebhook(lsOrderWebhook(ord2, `"id": "1",`, `"id": "2",`), "")
	other := lsInvoiceWebhook("subscription_payment_success", ord2, `"billing_reason": "initial"`, `"billing_reason": "updated"`,
		`"id": "1",`, `"id": "3",`, `"subtotal": 999`, `"subtotal": 1799`, `"total": 999`, `"total": 1799`)
	if rec := e.lsWebhook(other, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "manual_review") {
		t.Fatalf("non-period charge must go to manual review: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.lastEventStatus(); st != paymentEventManualReview {
		t.Fatalf("event status %q, want manual_review", st)
	}
	e.assertMonthsAhead(u2.ID, 1, "non-period charge")
}

// ---- S5：结算扣除退款 OUT，并可按收入通道筛选 ----

func TestPayFix4_SettleNetOfRefundsPerChannel(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	e.configureLS()
	configureSettlementTarget(t, e.payDB)
	NewLedgerHandler(e.payDB).RegisterRoutes(e.mux)
	_, admin := e.user("pf4_s5_admin", true)

	e.creemFirstOrder("pf4_s5")
	half := creemSample(creemSampleRefundCreated, `"refund_amount": 1210`, `"refund_amount": 605`,
		`"refunded_amount": 1210`, `"refunded_amount": 605`, `"status": "refunded"`, `"status": "partialRefund"`)
	e.webhook(half) // Creem：收 1000、退 500
	u2, _ := e.user("pf4_s5_ls", false)
	e.newLSOrder("ORD-PF4-S5", u2.ID, 1499)
	e.lsWebhook(lsOrderWebhook("ORD-PF4-S5"), "") // LemonSqueezy：收 1499

	settle := func(body string) []LedgerEntry {
		t.Helper()
		rec := e.do(http.MethodPost, "/api/v1/ledger/settle/batch", "Bearer", admin, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("settle %s: %d %s", body, rec.Code, rec.Body.String())
		}
		var resp struct {
			Data struct {
				OutEntry   *LedgerEntry  `json:"out_entry"`
				OutEntries []LedgerEntry `json:"out_entries"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Data.OutEntries) == 0 && resp.Data.OutEntry != nil {
			return []LedgerEntry{*resp.Data.OutEntry}
		}
		return resp.Data.OutEntries
	}
	got := settle(`{"channel":"PingPong","target_ref":"acct","pay_channel":"creem"}`)
	if len(got) != 1 || got[0].AmountCents != 500 {
		t.Fatalf("creem settlement must be income net of refunds (500), got %+v", got)
	}
	got = settle(`{"channel":"PingPong","target_ref":"acct"}`)
	if len(got) != 1 || got[0].AmountCents != 1499 {
		t.Fatalf("remaining settlement must cover only the LemonSqueezy income (1499), got %+v", got)
	}
}
