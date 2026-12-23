-- pay.db：账号与钱（ADR-0035）。时间 = UTC 秒；金额 = 整数分 + 币种；流量 -1 = 不限。
-- 外键与日志模式在连接串里设置；改结构时递增 store.go 的 schemaVersion 并加迁移。
CREATE TABLE meta (                     -- key_check：用主密钥加密的固定串，打开库时核对密钥没换
  name TEXT PRIMARY KEY, value BLOB NOT NULL
) STRICT;
CREATE TABLE users (                   -- 账号 + 当前权益，一户一行
  uid TEXT PRIMARY KEY CHECK (length(uid)=32),
  username TEXT UNIQUE,                 -- 注销后置 NULL
  email_enc BLOB, email_idx TEXT UNIQUE,
  phone_enc BLOB, phone_idx TEXT UNIQUE,
  password_hash TEXT,
  status TEXT NOT NULL CHECK (status IN ('active','disabled','closed')),
  plan_code TEXT, expire_at INTEGER NOT NULL DEFAULT 0, period_start INTEGER NOT NULL DEFAULT 0,
  traffic_limit INTEGER NOT NULL DEFAULT -1 CHECK (traffic_limit=-1 OR traffic_limit>0),
  max_devices INTEGER NOT NULL DEFAULT 3 CHECK (max_devices>0),
  terms_until INTEGER NOT NULL DEFAULT 0,  -- 下次需要重算缓存权益的时间；0 = 不需要
  created_at INTEGER NOT NULL,
  CHECK (status='closed' OR (username IS NOT NULL AND password_hash IS NOT NULL))
) STRICT;
CREATE TABLE plans (                    -- 后台可改；已售订单有快照，不受影响
  plan_code TEXT PRIMARY KEY, name TEXT NOT NULL,
  months INTEGER NOT NULL CHECK (months>=0), days INTEGER NOT NULL CHECK (days>=0),
  traffic_limit INTEGER NOT NULL CHECK (traffic_limit=-1 OR traffic_limit>0),
  max_devices INTEGER NOT NULL CHECK (max_devices>0),
  price_cents INTEGER NOT NULL CHECK (price_cents>=0), currency TEXT NOT NULL CHECK (length(currency)=3),
  on_sale INTEGER NOT NULL CHECK (on_sale IN (0,1)), sort INTEGER NOT NULL DEFAULT 0,
  CHECK (months+days>0)
) STRICT;
CREATE TABLE agreements (              -- 自动扣款授权；条款与价格按首次下单快照
  id INTEGER PRIMARY KEY, uid TEXT NOT NULL REFERENCES users(uid),
  channel TEXT NOT NULL, agreement_ref TEXT NOT NULL,
  plan_code TEXT NOT NULL REFERENCES plans(plan_code),
  months INTEGER NOT NULL, days INTEGER NOT NULL, traffic_limit INTEGER NOT NULL, max_devices INTEGER NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents>0), currency TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','past_due','cancel_pending','canceled')),
  next_charge_at INTEGER NOT NULL DEFAULT 0,  -- 仅中台发起型使用
  failures INTEGER NOT NULL DEFAULT 0,
  canceled_at INTEGER NOT NULL DEFAULT 0,      -- 决定取消的时间；晚于它的扣款不开通
  created_at INTEGER NOT NULL,
  UNIQUE (channel, agreement_ref)
) STRICT;
CREATE UNIQUE INDEX one_live_agreement ON agreements(uid) WHERE status IN ('active','past_due');
CREATE TABLE orders (                   -- 订单唯一一份；套餐条款按下单时快照
  order_no TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES users(uid),
  plan_code TEXT NOT NULL REFERENCES plans(plan_code),
  months INTEGER NOT NULL, days INTEGER NOT NULL, traffic_limit INTEGER NOT NULL, max_devices INTEGER NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents>=0), currency TEXT NOT NULL,
  refunded_cents INTEGER NOT NULL DEFAULT 0 CHECK (refunded_cents BETWEEN 0 AND amount_cents),
  auto_renew INTEGER NOT NULL DEFAULT 0 CHECK (auto_renew IN (0,1)),
  agreement_id INTEGER REFERENCES agreements(id),
  renewal INTEGER NOT NULL DEFAULT 0 CHECK (renewal IN (0,1)),
  charge_attempt INTEGER NOT NULL DEFAULT 0,      -- 中台发起型：扣款幂等键 = order_no + 次数
  checkout_info TEXT,                             -- 付款链接或说明
  checkout_expires_at INTEGER NOT NULL DEFAULT 0, -- 0 = 不过期
  period_end INTEGER NOT NULL DEFAULT 0,  -- 渠道给出的本期截止，0 = 无
  channel TEXT NOT NULL, checkout_ref TEXT, payment_ref TEXT,  -- 渠道的结账单号、付款号
  status TEXT NOT NULL CHECK (status IN ('pending','paid','refunded','partial_refund','disputed','failed','review')),
  created_at INTEGER NOT NULL, paid_at INTEGER,
  UNIQUE (channel, checkout_ref), UNIQUE (channel, payment_ref)
) STRICT;
-- 每个授权最多一张未结续费单：崩溃重来不会再建一张、再扣一次。
CREATE UNIQUE INDEX one_open_renewal ON orders(agreement_id) WHERE renewal=1 AND status IN ('pending','failed');
CREATE TABLE payment_events (           -- 网关回调原文；同一事件只处理一次
  channel TEXT NOT NULL, event_id TEXT NOT NULL, order_no TEXT,
  payload_enc BLOB,                     -- 归一化事件+原文（可能含买家邮箱地址）：加密存，到期或注销时置 NULL
  status TEXT NOT NULL CHECK (status IN ('received','done','review')), received_at INTEGER NOT NULL,
  PRIMARY KEY (channel, event_id)
) STRICT;
CREATE TABLE ledger (                   -- 唯一账本，只追加；ref 是渠道的资金变动号（一笔退款一个号）
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('income','refund','chargeback','chargeback_reversal','fee','payout','expense','adjust')),
  amount_cents INTEGER NOT NULL, currency TEXT NOT NULL, order_no TEXT REFERENCES orders(order_no),
  channel TEXT NOT NULL, ref TEXT NOT NULL, operator TEXT NOT NULL, at INTEGER NOT NULL,
  tax_cents INTEGER NOT NULL DEFAULT 0, paid_amount TEXT, paid_currency TEXT,  -- 实收（可能是 USDT 等，非两位小数）
  UNIQUE (channel, kind, ref)
) STRICT;
CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger BEGIN SELECT RAISE(ABORT,'ledger is append-only'); END;
CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger BEGIN SELECT RAISE(ABORT,'ledger is append-only'); END;
CREATE TABLE recon_items (              -- 与网关交易记录逐笔核对的结果
  run_at INTEGER NOT NULL, channel TEXT NOT NULL, gateway_ref TEXT NOT NULL, order_no TEXT,
  result TEXT NOT NULL CHECK (result IN ('matched','missing_local','missing_gateway','amount_mismatch')),
  resolved_by TEXT, PRIMARY KEY (run_at, channel, gateway_ref)
) STRICT;
CREATE TABLE channels (channel TEXT PRIMARY KEY, secrets_enc BLOB NOT NULL, enabled INTEGER NOT NULL CHECK (enabled IN (0,1))) STRICT;
CREATE TABLE assignments (              -- 一台一行，可扩展到多台备用
  uid TEXT NOT NULL REFERENCES users(uid), node_id INTEGER NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('primary','standby')), PRIMARY KEY (uid, node_id)
) STRICT;
CREATE UNIQUE INDEX one_primary ON assignments(uid) WHERE role='primary';
CREATE TABLE audit_log (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
CREATE INDEX orders_by_user ON orders(uid, created_at);
