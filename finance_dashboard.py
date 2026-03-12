"""
Dashboard de Controle Financeiro Empresarial
Tecnologias: Python + Flask + SQLite
"""

import sqlite3
import hashlib
import secrets
import json
import os
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, session, redirect, url_for

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DB_PATH = "finance.db"

# ──────────────────────────────────────────────
# DATABASE
# ──────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            company TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            type TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT,
            amount REAL NOT NULL,
            date TEXT NOT NULL,
            status TEXT DEFAULT 'concluido',
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS budgets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            limit_amount REAL NOT NULL,
            month TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Seed admin user
    admin_pw = hash_password("admin123")
    c.execute("INSERT OR IGNORE INTO users (name,email,password,role,company) VALUES (?,?,?,?,?)",
              ("Administrador", "admin@empresa.com", admin_pw, "admin", "Minha Empresa"))

    # Seed demo data
    c.execute("SELECT id FROM users WHERE email='admin@empresa.com'")
    row = c.fetchone()
    if row:
        uid = row[0]
        c.execute("SELECT COUNT(*) FROM transactions WHERE user_id=?", (uid,))
        if c.fetchone()[0] == 0:
            demo = [
                (uid, "receita", "Vendas", "Venda de produtos", 15000, "2025-03-01"),
                (uid, "receita", "Serviços", "Consultoria", 8500, "2025-03-05"),
                (uid, "receita", "Vendas", "Venda de software", 12000, "2025-03-10"),
                (uid, "despesa", "Salários", "Folha de pagamento", 9000, "2025-03-05"),
                (uid, "despesa", "Aluguel", "Escritório", 3500, "2025-03-01"),
                (uid, "despesa", "Marketing", "Google Ads", 2000, "2025-03-08"),
                (uid, "despesa", "Tecnologia", "Software licenças", 1200, "2025-03-12"),
                (uid, "despesa", "Operacional", "Material escritório", 450, "2025-03-15"),
                (uid, "receita", "Vendas", "Novos contratos", 18000, "2025-02-20"),
                (uid, "despesa", "Salários", "Folha fevereiro", 9000, "2025-02-05"),
                (uid, "receita", "Serviços", "Projeto especial", 6000, "2025-02-10"),
                (uid, "despesa", "Aluguel", "Escritório fev", 3500, "2025-02-01"),
            ]
            c.executemany("INSERT INTO transactions (user_id,type,category,description,amount,date) VALUES (?,?,?,?,?,?)", demo)

    conn.commit()
    conn.close()

def hash_password(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

# ──────────────────────────────────────────────
# AUTH HELPERS
# ──────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Não autorizado"}), 401
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") != "admin":
            return jsonify({"error": "Acesso negado"}), 403
        return f(*args, **kwargs)
    return decorated

# ──────────────────────────────────────────────
# API ROUTES
# ──────────────────────────────────────────────

@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email=? AND password=?",
                        (data["email"], hash_password(data["password"]))).fetchone()
    conn.close()
    if user:
        session["user_id"] = user["id"]
        session["name"] = user["name"]
        session["role"] = user["role"]
        session["company"] = user["company"]
        return jsonify({"ok": True, "name": user["name"], "role": user["role"]})
    return jsonify({"error": "Credenciais inválidas"}), 401

@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"ok": True})

@app.route("/api/me")
def me():
    if "user_id" not in session:
        return jsonify({"logged": False})
    return jsonify({"logged": True, "name": session["name"], "role": session["role"], "company": session.get("company","")})

# USERS (admin only)
@app.route("/api/users", methods=["GET"])
@login_required
@admin_required
def list_users():
    conn = get_db()
    users = conn.execute("SELECT id,name,email,role,company,created_at FROM users ORDER BY id").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])

@app.route("/api/users", methods=["POST"])
@login_required
@admin_required
def create_user():
    data = request.json
    if not all([data.get("name"), data.get("email"), data.get("password")]):
        return jsonify({"error": "Campos obrigatórios ausentes"}), 400
    conn = get_db()
    try:
        conn.execute("INSERT INTO users (name,email,password,role,company) VALUES (?,?,?,?,?)",
                     (data["name"], data["email"], hash_password(data["password"]),
                      data.get("role","user"), data.get("company","")))
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "E-mail já cadastrado"}), 409
    finally:
        conn.close()
    return jsonify({"ok": True})

@app.route("/api/users/<int:uid>", methods=["DELETE"])
@login_required
@admin_required
def delete_user(uid):
    if uid == session["user_id"]:
        return jsonify({"error": "Não é possível excluir o próprio usuário"}), 400
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=?", (uid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})

# TRANSACTIONS
@app.route("/api/transactions", methods=["GET"])
@login_required
def list_transactions():
    uid = session["user_id"]
    role = session["role"]
    conn = get_db()
    if role == "admin":
        rows = conn.execute("""
            SELECT t.*, u.name as user_name FROM transactions t
            JOIN users u ON t.user_id=u.id ORDER BY t.date DESC LIMIT 100
        """).fetchall()
    else:
        rows = conn.execute("""
            SELECT t.*, u.name as user_name FROM transactions t
            JOIN users u ON t.user_id=u.id
            WHERE t.user_id=? ORDER BY t.date DESC LIMIT 100
        """, (uid,)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/transactions", methods=["POST"])
@login_required
def create_transaction():
    data = request.json
    uid = session["user_id"]
    conn = get_db()
    conn.execute("INSERT INTO transactions (user_id,type,category,description,amount,date,status) VALUES (?,?,?,?,?,?,?)",
                 (uid, data["type"], data["category"], data.get("description",""),
                  float(data["amount"]), data["date"], data.get("status","concluido")))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})

@app.route("/api/transactions/<int:tid>", methods=["DELETE"])
@login_required
def delete_transaction(tid):
    uid = session["user_id"]
    conn = get_db()
    if session["role"] == "admin":
        conn.execute("DELETE FROM transactions WHERE id=?", (tid,))
    else:
        conn.execute("DELETE FROM transactions WHERE id=? AND user_id=?", (tid, uid))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})

# DASHBOARD SUMMARY
@app.route("/api/summary")
@login_required
def summary():
    uid = session["user_id"]
    role = session["role"]
    conn = get_db()

    where = "" if role == "admin" else f"WHERE user_id={uid}"

    receitas = conn.execute(f"SELECT COALESCE(SUM(amount),0) FROM transactions {where} {'AND' if where else 'WHERE'} type='receita'".replace("  "," ")).fetchone()[0]
    if not where:
        receitas = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE type='receita'").fetchone()[0]
        despesas = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE type='despesa'").fetchone()[0]
        total_tx = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
    else:
        receitas = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE user_id=? AND type='receita'", (uid,)).fetchone()[0]
        despesas = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE user_id=? AND type='despesa'", (uid,)).fetchone()[0]
        total_tx = conn.execute("SELECT COUNT(*) FROM transactions WHERE user_id=?", (uid,)).fetchone()[0]

    # monthly chart
    if role == "admin":
        monthly = conn.execute("""
            SELECT strftime('%Y-%m', date) as month,
                   SUM(CASE WHEN type='receita' THEN amount ELSE 0 END) as receitas,
                   SUM(CASE WHEN type='despesa' THEN amount ELSE 0 END) as despesas
            FROM transactions GROUP BY month ORDER BY month DESC LIMIT 6
        """).fetchall()
        by_cat = conn.execute("""
            SELECT category, SUM(amount) as total, type
            FROM transactions GROUP BY category,type ORDER BY total DESC LIMIT 10
        """).fetchall()
    else:
        monthly = conn.execute("""
            SELECT strftime('%Y-%m', date) as month,
                   SUM(CASE WHEN type='receita' THEN amount ELSE 0 END) as receitas,
                   SUM(CASE WHEN type='despesa' THEN amount ELSE 0 END) as despesas
            FROM transactions WHERE user_id=? GROUP BY month ORDER BY month DESC LIMIT 6
        """, (uid,)).fetchall()
        by_cat = conn.execute("""
            SELECT category, SUM(amount) as total, type
            FROM transactions WHERE user_id=? GROUP BY category,type ORDER BY total DESC LIMIT 10
        """, (uid,)).fetchall()

    conn.close()
    return jsonify({
        "receitas": receitas,
        "despesas": despesas,
        "saldo": receitas - despesas,
        "total_transactions": total_tx,
        "monthly": [dict(r) for r in reversed(monthly)],
        "by_category": [dict(r) for r in by_cat]
    })

# ──────────────────────────────────────────────
# MAIN PAGE
# ──────────────────────────────────────────────

HTML = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>FinControl Pro — Dashboard Financeiro</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=DM+Mono:wght@400;500&family=DM+Sans:wght@300;400;500&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
:root {
  --bg: #0a0c10;
  --surface: #111318;
  --surface2: #181c24;
  --border: #222731;
  --accent: #00d4aa;
  --accent2: #7c6ef5;
  --danger: #ff4d6d;
  --warn: #ffbe0b;
  --text: #e8eaf0;
  --muted: #6b7280;
  --card-radius: 16px;
  --font-display: 'Syne', sans-serif;
  --font-body: 'DM Sans', sans-serif;
  --font-mono: 'DM Mono', monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--text); font-family: var(--font-body); min-height: 100vh; overflow-x: hidden; }
/* Login */
#login-screen {
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh;
  background: radial-gradient(ellipse at 20% 50%, rgba(0,212,170,.12) 0%, transparent 60%),
              radial-gradient(ellipse at 80% 20%, rgba(124,110,245,.12) 0%, transparent 60%),
              var(--bg);
}
.login-card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 24px; padding: 48px 40px; width: 420px;
  box-shadow: 0 40px 80px rgba(0,0,0,.5);
  animation: slideUp .5s ease;
}
@keyframes slideUp { from { opacity:0; transform:translateY(30px); } to { opacity:1; transform:translateY(0); } }
.login-logo { font-family: var(--font-display); font-size: 28px; font-weight: 800;
  background: linear-gradient(135deg, var(--accent), var(--accent2));
  -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 8px; }
.login-sub { color: var(--muted); font-size: 14px; margin-bottom: 36px; }
.field { margin-bottom: 20px; }
.field label { display: block; font-size: 12px; font-weight: 500; color: var(--muted); margin-bottom: 8px; letter-spacing: .06em; text-transform: uppercase; }
.field input { width: 100%; background: var(--surface2); border: 1px solid var(--border);
  border-radius: 10px; padding: 12px 16px; color: var(--text); font-family: var(--font-body);
  font-size: 15px; outline: none; transition: border-color .2s; }
.field input:focus { border-color: var(--accent); }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  padding: 12px 24px; border-radius: 10px; border: none; cursor: pointer;
  font-family: var(--font-display); font-weight: 600; font-size: 14px;
  transition: all .2s; white-space: nowrap; }
.btn-primary { background: var(--accent); color: #0a0c10; width: 100%; }
.btn-primary:hover { background: #00bfa3; transform: translateY(-1px); box-shadow: 0 8px 24px rgba(0,212,170,.3); }
.btn-danger { background: rgba(255,77,109,.15); color: var(--danger); border: 1px solid rgba(255,77,109,.3); }
.btn-danger:hover { background: rgba(255,77,109,.25); }
.btn-ghost { background: transparent; color: var(--text); border: 1px solid var(--border); }
.btn-ghost:hover { background: var(--surface2); }
.btn-sm { padding: 7px 14px; font-size: 12px; border-radius: 7px; }
.err-msg { color: var(--danger); font-size: 13px; margin-top: 12px; text-align: center; min-height: 18px; }
/* App Layout */
#app { display: none; }
.sidebar {
  position: fixed; left: 0; top: 0; bottom: 0; width: 240px;
  background: var(--surface); border-right: 1px solid var(--border);
  padding: 28px 0; display: flex; flex-direction: column; z-index: 100;
}
.sidebar-logo { padding: 0 24px 28px; border-bottom: 1px solid var(--border); }
.sidebar-logo .logo-text { font-family: var(--font-display); font-weight: 800; font-size: 20px;
  background: linear-gradient(135deg, var(--accent), var(--accent2));
  -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.sidebar-logo .logo-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
.nav { flex: 1; padding: 20px 12px; display: flex; flex-direction: column; gap: 4px; }
.nav-item { display: flex; align-items: center; gap: 12px; padding: 10px 12px;
  border-radius: 10px; cursor: pointer; color: var(--muted); font-size: 14px;
  font-weight: 500; transition: all .15s; }
.nav-item:hover { background: var(--surface2); color: var(--text); }
.nav-item.active { background: rgba(0,212,170,.12); color: var(--accent); }
.nav-item svg { flex-shrink: 0; }
.sidebar-user { padding: 16px 24px; border-top: 1px solid var(--border); }
.user-info { font-size: 13px; font-weight: 600; margin-bottom: 2px; }
.user-role { font-size: 11px; color: var(--muted); }
.main { margin-left: 240px; padding: 32px; min-height: 100vh; }
.page { display: none; }
.page.active { display: block; animation: fadeIn .3s ease; }
@keyframes fadeIn { from { opacity:0; } to { opacity:1; } }
.page-header { margin-bottom: 28px; }
.page-title { font-family: var(--font-display); font-size: 26px; font-weight: 700; }
.page-sub { color: var(--muted); font-size: 14px; margin-top: 4px; }
/* Cards */
.cards-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 28px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 22px; position: relative; overflow: hidden; transition: border-color .2s; }
.card:hover { border-color: var(--accent); }
.card-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .08em; font-weight: 500; }
.card-value { font-family: var(--font-mono); font-size: 28px; font-weight: 500; margin: 8px 0 4px; }
.card-change { font-size: 12px; }
.card-icon { position: absolute; right: 20px; top: 20px; opacity: .15; font-size: 32px; }
.text-green { color: var(--accent); }
.text-red { color: var(--danger); }
.text-purple { color: var(--accent2); }
.text-yellow { color: var(--warn); }
/* Charts */
.charts-row { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; margin-bottom: 28px; }
.chart-card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 24px; }
.chart-title { font-family: var(--font-display); font-size: 15px; font-weight: 600; margin-bottom: 20px; }
/* Table */
.table-card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); overflow: hidden; }
.table-header { padding: 20px 24px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border); }
.table-title { font-family: var(--font-display); font-weight: 600; font-size: 15px; }
table { width: 100%; border-collapse: collapse; }
th { padding: 12px 24px; text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); font-weight: 500; background: var(--surface2); }
td { padding: 14px 24px; font-size: 13px; border-bottom: 1px solid var(--border); }
tr:last-child td { border-bottom: none; }
tr:hover td { background: rgba(255,255,255,.02); }
.badge { display: inline-block; padding: 3px 10px; border-radius: 20px; font-size: 11px; font-weight: 500; }
.badge-receita { background: rgba(0,212,170,.15); color: var(--accent); }
.badge-despesa { background: rgba(255,77,109,.15); color: var(--danger); }
.badge-concluido { background: rgba(0,212,170,.1); color: var(--accent); }
.badge-pendente { background: rgba(255,190,11,.1); color: var(--warn); }
/* Modal */
.modal-overlay { position: fixed; inset: 0; background: rgba(0,0,0,.7); z-index: 200;
  display: flex; align-items: center; justify-content: center; display: none; }
.modal-overlay.open { display: flex; animation: fadeIn .2s; }
.modal { background: var(--surface); border: 1px solid var(--border); border-radius: 20px; padding: 32px; width: 460px; max-width: 90vw; }
.modal-title { font-family: var(--font-display); font-weight: 700; font-size: 18px; margin-bottom: 24px; }
.modal-actions { display: flex; gap: 10px; margin-top: 24px; justify-content: flex-end; }
.form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
select { width: 100%; background: var(--surface2); border: 1px solid var(--border);
  border-radius: 10px; padding: 12px 16px; color: var(--text);
  font-family: var(--font-body); font-size: 15px; outline: none; }
select:focus { border-color: var(--accent); }
/* Search */
.search-box { display: flex; align-items: center; gap: 10px; margin-bottom: 16px; }
.search-input { flex: 1; background: var(--surface2); border: 1px solid var(--border);
  border-radius: 10px; padding: 10px 16px; color: var(--text);
  font-family: var(--font-body); font-size: 14px; outline: none; }
.search-input:focus { border-color: var(--accent); }
/* Toast */
.toast { position: fixed; bottom: 30px; right: 30px; background: var(--surface);
  border: 1px solid var(--border); border-radius: 12px; padding: 14px 20px;
  font-size: 14px; z-index: 999; box-shadow: 0 20px 40px rgba(0,0,0,.4);
  animation: slideUp .3s; display: none; }
.toast.show { display: block; }
.toast.success { border-color: var(--accent); color: var(--accent); }
.toast.error { border-color: var(--danger); color: var(--danger); }
/* Responsive tweak */
@media (max-width: 1100px) {
  .cards-grid { grid-template-columns: repeat(2,1fr); }
  .charts-row { grid-template-columns: 1fr; }
}
@media (max-width: 800px) {
  .sidebar { transform: translateX(-100%); }
  .main { margin-left: 0; padding: 16px; }
}
</style>
</head>
<body>

<!-- LOGIN -->
<div id="login-screen">
  <div class="login-card">
    <div class="login-logo">FinControl Pro</div>
    <p class="login-sub">Dashboard de Controle Financeiro Empresarial</p>
    <div class="field"><label>E-mail</label><input id="l-email" type="email" placeholder="admin@empresa.com" value="admin@empresa.com"></div>
    <div class="field"><label>Senha</label><input id="l-pass" type="password" placeholder="••••••••" value="admin123"></div>
    <button class="btn btn-primary" onclick="doLogin()">Entrar</button>
    <div class="err-msg" id="login-err"></div>
    <p style="text-align:center;font-size:12px;color:var(--muted);margin-top:20px">Demo: admin@empresa.com / admin123</p>
  </div>
</div>

<!-- APP -->
<div id="app">
  <aside class="sidebar">
    <div class="sidebar-logo">
      <div class="logo-text">FinControl</div>
      <div class="logo-sub" id="company-name">Empresa</div>
    </div>
    <nav class="nav">
      <div class="nav-item active" onclick="showPage('dashboard')" id="nav-dashboard">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>
        Dashboard
      </div>
      <div class="nav-item" onclick="showPage('transactions')" id="nav-transactions">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="1" x2="12" y2="23"/><path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/></svg>
        Transações
      </div>
      <div class="nav-item" onclick="showPage('users')" id="nav-users" style="display:none">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
        Usuários
      </div>
      <div class="nav-item" onclick="showPage('reports')" id="nav-reports">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14,2 14,8 20,8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10,9 9,9 8,9"/></svg>
        Relatórios
      </div>
    </nav>
    <div class="sidebar-user">
      <div class="user-info" id="user-name">—</div>
      <div class="user-role" id="user-role">—</div>
      <button class="btn btn-ghost btn-sm" style="margin-top:10px;width:100%" onclick="doLogout()">Sair</button>
    </div>
  </aside>

  <main class="main">
    <!-- DASHBOARD -->
    <div class="page active" id="page-dashboard">
      <div class="page-header">
        <div class="page-title">Dashboard</div>
        <div class="page-sub">Visão geral financeira da empresa</div>
      </div>
      <div class="cards-grid">
        <div class="card"><div class="card-icon">💰</div><div class="card-label">Total Receitas</div><div class="card-value text-green" id="d-receitas">—</div><div class="card-change text-green">Acumulado total</div></div>
        <div class="card"><div class="card-icon">📉</div><div class="card-label">Total Despesas</div><div class="card-value text-red" id="d-despesas">—</div><div class="card-change text-red">Acumulado total</div></div>
        <div class="card"><div class="card-icon">📊</div><div class="card-label">Saldo Líquido</div><div class="card-value text-purple" id="d-saldo">—</div><div class="card-change" id="d-saldo-pct">—</div></div>
        <div class="card"><div class="card-icon">🔢</div><div class="card-label">Transações</div><div class="card-value text-yellow" id="d-txcount">—</div><div class="card-change text-yellow">Total registradas</div></div>
      </div>
      <div class="charts-row">
        <div class="chart-card"><div class="chart-title">Receitas vs Despesas (Mensal)</div><canvas id="chartMonthly" height="200"></canvas></div>
        <div class="chart-card"><div class="chart-title">Distribuição por Categoria</div><canvas id="chartCat" height="200"></canvas></div>
      </div>
      <div class="table-card">
        <div class="table-header"><div class="table-title">Últimas Transações</div></div>
        <div id="recent-table-wrap"></div>
      </div>
    </div>

    <!-- TRANSACTIONS -->
    <div class="page" id="page-transactions">
      <div class="page-header" style="display:flex;justify-content:space-between;align-items:flex-start">
        <div><div class="page-title">Transações</div><div class="page-sub">Gerencie receitas e despesas</div></div>
        <button class="btn btn-primary" onclick="openTxModal()">+ Nova Transação</button>
      </div>
      <div class="search-box">
        <input class="search-input" placeholder="Buscar por descrição ou categoria..." id="tx-search" oninput="filterTx()">
        <select id="tx-type-filter" onchange="filterTx()" style="width:160px">
          <option value="">Todos os tipos</option>
          <option value="receita">Receitas</option>
          <option value="despesa">Despesas</option>
        </select>
      </div>
      <div class="table-card">
        <div id="tx-table-wrap"></div>
      </div>
    </div>

    <!-- USERS -->
    <div class="page" id="page-users">
      <div class="page-header" style="display:flex;justify-content:space-between;align-items:flex-start">
        <div><div class="page-title">Usuários</div><div class="page-sub">Gerenciamento de acessos</div></div>
        <button class="btn btn-primary" onclick="openUserModal()">+ Novo Usuário</button>
      </div>
      <div class="table-card"><div id="users-table-wrap"></div></div>
    </div>

    <!-- REPORTS -->
    <div class="page" id="page-reports">
      <div class="page-header"><div class="page-title">Relatórios</div><div class="page-sub">Análise financeira detalhada</div></div>
      <div class="charts-row" style="grid-template-columns:1fr 1fr">
        <div class="chart-card"><div class="chart-title">Receitas por Categoria</div><canvas id="chartRec" height="260"></canvas></div>
        <div class="chart-card"><div class="chart-title">Despesas por Categoria</div><canvas id="chartDesp" height="260"></canvas></div>
      </div>
      <div class="chart-card" style="margin-top:16px"><div class="chart-title">Evolução do Saldo</div><canvas id="chartSaldo" height="140"></canvas></div>
    </div>
  </main>
</div>

<!-- MODALS -->
<div class="modal-overlay" id="tx-modal">
  <div class="modal">
    <div class="modal-title">Nova Transação</div>
    <div class="form-row">
      <div class="field"><label>Tipo</label>
        <select id="tx-type"><option value="receita">Receita</option><option value="despesa">Despesa</option></select></div>
      <div class="field"><label>Categoria</label>
        <select id="tx-cat">
          <option>Vendas</option><option>Serviços</option><option>Salários</option>
          <option>Aluguel</option><option>Marketing</option><option>Tecnologia</option>
          <option>Operacional</option><option>Impostos</option><option>Outros</option>
        </select></div>
    </div>
    <div class="field"><label>Descrição</label><input type="text" id="tx-desc" placeholder="Descreva a transação"></div>
    <div class="form-row">
      <div class="field"><label>Valor (R$)</label><input type="number" id="tx-amount" placeholder="0,00" min="0" step="0.01"></div>
      <div class="field"><label>Data</label><input type="date" id="tx-date"></div>
    </div>
    <div class="field"><label>Status</label>
      <select id="tx-status"><option value="concluido">Concluído</option><option value="pendente">Pendente</option></select></div>
    <div class="modal-actions">
      <button class="btn btn-ghost" onclick="closeTxModal()">Cancelar</button>
      <button class="btn btn-primary" onclick="saveTx()">Salvar</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="user-modal">
  <div class="modal">
    <div class="modal-title">Novo Usuário</div>
    <div class="form-row">
      <div class="field"><label>Nome</label><input type="text" id="u-name" placeholder="Nome completo"></div>
      <div class="field"><label>Empresa</label><input type="text" id="u-company" placeholder="Nome da empresa"></div>
    </div>
    <div class="field"><label>E-mail</label><input type="email" id="u-email" placeholder="email@empresa.com"></div>
    <div class="form-row">
      <div class="field"><label>Senha</label><input type="password" id="u-pass" placeholder="Senha de acesso"></div>
      <div class="field"><label>Perfil</label>
        <select id="u-role"><option value="user">Usuário</option><option value="admin">Administrador</option></select></div>
    </div>
    <div class="err-msg" id="user-err"></div>
    <div class="modal-actions">
      <button class="btn btn-ghost" onclick="closeUserModal()">Cancelar</button>
      <button class="btn btn-primary" onclick="saveUser()">Criar Usuário</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const fmt = v => 'R$ ' + Number(v).toLocaleString('pt-BR', {minimumFractionDigits:2});
let allTx = [];
let chartMonthly, chartCat, chartRec, chartDesp, chartSaldo;

// ── AUTH ──
async function doLogin() {
  const email = document.getElementById('l-email').value;
  const pass = document.getElementById('l-pass').value;
  const res = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({email, password:pass})});
  const d = await res.json();
  if (d.ok) {
    document.getElementById('login-screen').style.display = 'none';
    document.getElementById('app').style.display = 'block';
    document.getElementById('user-name').textContent = d.name;
    document.getElementById('user-role').textContent = d.role === 'admin' ? '🔑 Administrador' : '👤 Usuário';
    if (d.role === 'admin') document.getElementById('nav-users').style.display = 'flex';
    loadCompany();
    showPage('dashboard');
  } else {
    document.getElementById('login-err').textContent = d.error;
  }
}

async function doLogout() {
  await fetch('/api/logout', {method:'POST'});
  location.reload();
}

async function loadCompany() {
  const r = await fetch('/api/me');
  const d = await r.json();
  if (d.company) document.getElementById('company-name').textContent = d.company;
}

document.getElementById('l-pass').addEventListener('keydown', e => { if(e.key==='Enter') doLogin(); });

// ── NAVIGATION ──
function showPage(name) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById('page-'+name).classList.add('active');
  document.getElementById('nav-'+name).classList.add('active');
  if (name === 'dashboard') loadDashboard();
  if (name === 'transactions') loadTransactions();
  if (name === 'users') loadUsers();
  if (name === 'reports') loadReports();
}

// ── DASHBOARD ──
async function loadDashboard() {
  const r = await fetch('/api/summary');
  const d = await r.json();
  document.getElementById('d-receitas').textContent = fmt(d.receitas);
  document.getElementById('d-despesas').textContent = fmt(d.despesas);
  document.getElementById('d-saldo').textContent = fmt(d.saldo);
  document.getElementById('d-saldo-pct').textContent = d.saldo >= 0 ? '✅ Positivo' : '⚠️ Negativo';
  document.getElementById('d-saldo-pct').style.color = d.saldo >= 0 ? 'var(--accent)' : 'var(--danger)';
  document.getElementById('d-txcount').textContent = d.total_transactions;

  const labels = d.monthly.map(m => m.month);
  const recs = d.monthly.map(m => m.receitas);
  const desps = d.monthly.map(m => m.despesas);

  if (chartMonthly) chartMonthly.destroy();
  chartMonthly = new Chart(document.getElementById('chartMonthly'), {
    type: 'bar',
    data: { labels, datasets: [
      {label:'Receitas', data:recs, backgroundColor:'rgba(0,212,170,.7)', borderRadius:6},
      {label:'Despesas', data:desps, backgroundColor:'rgba(255,77,109,.7)', borderRadius:6}
    ]},
    options: { responsive:true, plugins:{legend:{labels:{color:'#9ca3af'}}},
      scales: { x:{ticks:{color:'#9ca3af'}, grid:{color:'#1f2937'}}, y:{ticks:{color:'#9ca3af'}, grid:{color:'#1f2937'}} } }
  });

  const cats = d.by_category;
  if (chartCat) chartCat.destroy();
  chartCat = new Chart(document.getElementById('chartCat'), {
    type: 'doughnut',
    data: { labels: cats.map(c=>c.category),
      datasets:[{data: cats.map(c=>c.total),
        backgroundColor:['#00d4aa','#7c6ef5','#ff4d6d','#ffbe0b','#06b6d4','#f59e0b','#10b981','#8b5cf6','#ef4444','#3b82f6']}] },
    options: { responsive:true, plugins:{legend:{labels:{color:'#9ca3af', font:{size:11}}}} }
  });

  // recent
  const txRes = await fetch('/api/transactions');
  allTx = await txRes.json();
  renderRecentTable(allTx.slice(0,8));
}

function renderRecentTable(rows) {
  const w = document.getElementById('recent-table-wrap');
  if (!rows.length) { w.innerHTML = '<p style="padding:24px;color:var(--muted);text-align:center">Nenhuma transação encontrada</p>'; return; }
  w.innerHTML = `<table><thead><tr><th>Data</th><th>Descrição</th><th>Categoria</th><th>Tipo</th><th>Valor</th><th>Status</th></tr></thead>
  <tbody>${rows.map(t=>`<tr>
    <td style="font-family:var(--font-mono);font-size:12px">${t.date}</td>
    <td>${t.description||'—'}</td>
    <td>${t.category}</td>
    <td><span class="badge badge-${t.type}">${t.type}</span></td>
    <td style="font-family:var(--font-mono)">${fmt(t.amount)}</td>
    <td><span class="badge badge-${t.status}">${t.status}</span></td>
  </tr>`).join('')}</tbody></table>`;
}

// ── TRANSACTIONS ──
async function loadTransactions() {
  const r = await fetch('/api/transactions');
  allTx = await r.json();
  renderTxTable(allTx);
}

function renderTxTable(rows) {
  const w = document.getElementById('tx-table-wrap');
  if (!rows.length) { w.innerHTML = '<p style="padding:24px;color:var(--muted);text-align:center">Nenhuma transação</p>'; return; }
  w.innerHTML = `<table><thead><tr><th>Data</th><th>Descrição</th><th>Categoria</th><th>Tipo</th><th>Valor</th><th>Status</th><th>Ação</th></tr></thead>
  <tbody>${rows.map(t=>`<tr>
    <td style="font-family:var(--font-mono);font-size:12px">${t.date}</td>
    <td>${t.description||'—'}</td>
    <td>${t.category}</td>
    <td><span class="badge badge-${t.type}">${t.type}</span></td>
    <td style="font-family:var(--font-mono)">${fmt(t.amount)}</td>
    <td><span class="badge badge-${t.status}">${t.status}</span></td>
    <td><button class="btn btn-danger btn-sm" onclick="deleteTx(${t.id})">Excluir</button></td>
  </tr>`).join('')}</tbody></table>`;
}

function filterTx() {
  const q = document.getElementById('tx-search').value.toLowerCase();
  const type = document.getElementById('tx-type-filter').value;
  const filtered = allTx.filter(t =>
    (!type || t.type === type) &&
    (!q || (t.description||'').toLowerCase().includes(q) || t.category.toLowerCase().includes(q))
  );
  renderTxTable(filtered);
}

function openTxModal() {
  document.getElementById('tx-date').value = new Date().toISOString().split('T')[0];
  document.getElementById('tx-modal').classList.add('open');
}
function closeTxModal() { document.getElementById('tx-modal').classList.remove('open'); }

async function saveTx() {
  const data = {
    type: document.getElementById('tx-type').value,
    category: document.getElementById('tx-cat').value,
    description: document.getElementById('tx-desc').value,
    amount: document.getElementById('tx-amount').value,
    date: document.getElementById('tx-date').value,
    status: document.getElementById('tx-status').value
  };
  if (!data.amount || !data.date) { showToast('Preencha todos os campos', 'error'); return; }
  const r = await fetch('/api/transactions', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
  const d = await r.json();
  if (d.ok) { closeTxModal(); loadTransactions(); showToast('Transação criada com sucesso!', 'success'); }
}

async function deleteTx(id) {
  if (!confirm('Excluir esta transação?')) return;
  await fetch('/api/transactions/'+id, {method:'DELETE'});
  loadTransactions();
  showToast('Transação excluída', 'success');
}

// ── USERS ──
async function loadUsers() {
  const r = await fetch('/api/users');
  const users = await r.json();
  const w = document.getElementById('users-table-wrap');
  w.innerHTML = `<table><thead><tr><th>Nome</th><th>E-mail</th><th>Empresa</th><th>Perfil</th><th>Criado em</th><th>Ação</th></tr></thead>
  <tbody>${users.map(u=>`<tr>
    <td>${u.name}</td>
    <td style="font-family:var(--font-mono);font-size:12px">${u.email}</td>
    <td>${u.company||'—'}</td>
    <td><span class="badge ${u.role==='admin'?'badge-receita':'badge-pendente'}">${u.role}</span></td>
    <td style="font-family:var(--font-mono);font-size:12px">${u.created_at.split(' ')[0]}</td>
    <td><button class="btn btn-danger btn-sm" onclick="deleteUser(${u.id})">Excluir</button></td>
  </tr>`).join('')}</tbody></table>`;
}

function openUserModal() { document.getElementById('user-err').textContent=''; document.getElementById('user-modal').classList.add('open'); }
function closeUserModal() { document.getElementById('user-modal').classList.remove('open'); }

async function saveUser() {
  const data = {
    name: document.getElementById('u-name').value,
    email: document.getElementById('u-email').value,
    password: document.getElementById('u-pass').value,
    company: document.getElementById('u-company').value,
    role: document.getElementById('u-role').value
  };
  const r = await fetch('/api/users', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
  const d = await r.json();
  if (d.ok) { closeUserModal(); loadUsers(); showToast('Usuário criado!', 'success'); }
  else document.getElementById('user-err').textContent = d.error;
}

async function deleteUser(id) {
  if (!confirm('Excluir este usuário?')) return;
  const r = await fetch('/api/users/'+id, {method:'DELETE'});
  const d = await r.json();
  if (d.ok) { loadUsers(); showToast('Usuário removido', 'success'); }
  else showToast(d.error, 'error');
}

// ── REPORTS ──
async function loadReports() {
  const r = await fetch('/api/summary');
  const d = await r.json();

  const recCats = d.by_category.filter(c=>c.type==='receita');
  const despCats = d.by_category.filter(c=>c.type==='despesa');
  const palette = ['#00d4aa','#7c6ef5','#ffbe0b','#06b6d4','#10b981','#f59e0b','#8b5cf6'];

  if (chartRec) chartRec.destroy();
  chartRec = new Chart(document.getElementById('chartRec'), {
    type:'pie', data:{labels:recCats.map(c=>c.category), datasets:[{data:recCats.map(c=>c.total), backgroundColor:palette}]},
    options:{plugins:{legend:{labels:{color:'#9ca3af'}}}}
  });
  if (chartDesp) chartDesp.destroy();
  chartDesp = new Chart(document.getElementById('chartDesp'), {
    type:'pie', data:{labels:despCats.map(c=>c.category), datasets:[{data:despCats.map(c=>c.total), backgroundColor:palette.reverse()}]},
    options:{plugins:{legend:{labels:{color:'#9ca3af'}}}}
  });

  const labels = d.monthly.map(m=>m.month);
  const saldos = d.monthly.map(m=>m.receitas - m.despesas);
  if (chartSaldo) chartSaldo.destroy();
  chartSaldo = new Chart(document.getElementById('chartSaldo'), {
    type:'line', data:{labels, datasets:[{label:'Saldo', data:saldos, borderColor:'#7c6ef5', backgroundColor:'rgba(124,110,245,.15)', fill:true, tension:.4, pointBackgroundColor:'#7c6ef5'}]},
    options:{responsive:true, plugins:{legend:{labels:{color:'#9ca3af'}}},
      scales:{x:{ticks:{color:'#9ca3af'},grid:{color:'#1f2937'}}, y:{ticks:{color:'#9ca3af'},grid:{color:'#1f2937'}}}}
  });
}

// ── TOAST ──
function showToast(msg, type='success') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast show ' + type;
  setTimeout(() => t.className = 'toast', 3000);
}

// close modals on overlay click
document.querySelectorAll('.modal-overlay').forEach(o => o.addEventListener('click', e => { if(e.target===o) o.classList.remove('open'); }));
</script>
</body>
</html>
"""

@app.route("/")
def index():
    return HTML

if __name__ == "__main__":
    init_db()
    print("\n" + "="*50)
    print("  FinControl Pro — Dashboard Financeiro")
    print("="*50)
    print("  URL: http://localhost:5000")
    print("  Login: admin@empresa.com")
    print("  Senha: admin123")
    print("="*50 + "\n")
    app.run(debug=True, port=5000)
