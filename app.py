import os, sqlite3, secrets
from functools import wraps
from flask import Flask,g,request,session,redirect,url_for,flash,render_template,abort
from werkzeug.security import generate_password_hash,check_password_hash
app=Flask(__name__); app.secret_key=os.environ.get("AQARAT_SECRET_KEY") or secrets.token_hex(32)
DB=os.path.join(os.path.dirname(__file__),"aqarat.sqlite3")
def db():
 if "db" not in g:
  g.db=sqlite3.connect(DB); g.db.row_factory=sqlite3.Row
 return g.db
@app.teardown_appcontext
def close(e):
 c=g.pop("db",None)
 if c: c.close()
def init():
 c=sqlite3.connect(DB)
 c.executescript("""
 CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,email TEXT UNIQUE,password_hash TEXT,role TEXT DEFAULT 'user');
 CREATE TABLE IF NOT EXISTS ads(id INTEGER PRIMARY KEY,user_id INTEGER,title TEXT,city TEXT,district TEXT,kind TEXT,ptype TEXT,price REAL,area REAL,phone TEXT,description TEXT,level TEXT,fee REAL,status TEXT DEFAULT 'pending',note TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);
 """); c.commit(); c.close()
def fee(p,l):
 a=[30,60,90] if p<300000 else [60,120,180] if p<=500000 else [90,180,270] if p<=800000 else [120,240,360] if p<=1000000 else [150,300,450]
 return a[{"normal":0,"featured":1,"vip":2}[l]]
def logged(f):
 @wraps(f)
 def w(*a,**k):
  if not session.get("uid"): return redirect(url_for("login"))
  return f(*a,**k)
 return w
def owner(f):
 @wraps(f)
 def w(*a,**k):
  if session.get("role")!="owner": abort(403)
  return f(*a,**k)
 return w
@app.route("/")
def home():
 ads=db().execute("SELECT ads.*,users.username FROM ads JOIN users ON users.id=ads.user_id WHERE status='approved' ORDER BY id DESC").fetchall()
 return render_template("home.html",ads=ads)
@app.route("/setup",methods=["GET","POST"])
def setup():
 if db().execute("SELECT 1 FROM users WHERE role='owner'").fetchone(): return redirect("/login")
 if request.method=="POST":
  u=request.form["username"].strip() or "Owner"; em=request.form.get("email","").strip() or None; pw=request.form["password"]
  if len(pw)<12: flash("كلمة المرور يجب أن تكون 12 حرفاً على الأقل.")
  else:
   try:
    db().execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,'owner')",(u,em,generate_password_hash(pw))); db().commit(); flash("تم إنشاء حساب المالك. سجل الدخول."); return redirect("/login")
   except sqlite3.IntegrityError: flash("اسم المستخدم أو البريد مستخدم.")
 return render_template("setup.html")
@app.route("/register",methods=["GET","POST"])
def register():
 if request.method=="POST":
  u=request.form["username"].strip(); em=request.form.get("email","").strip() or None; pw=request.form["password"]
  if len(pw)<10: flash("كلمة المرور 10 أحرف على الأقل.")
  else:
   try:
    db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",(u,em,generate_password_hash(pw))); db().commit(); flash("تم إنشاء الحساب."); return redirect("/login")
   except sqlite3.IntegrityError: flash("اسم المستخدم أو البريد مستخدم.")
 return render_template("register.html")
@app.route("/login",methods=["GET","POST"])
def login():
 if request.method=="POST":
  x=request.form["identity"].strip(); u=db().execute("SELECT * FROM users WHERE username=? OR email=?",(x,x)).fetchone()
  if u and check_password_hash(u["password_hash"],request.form["password"]):
   session.clear(); session.update(uid=u["id"],username=u["username"],role=u["role"]); return redirect("/admin" if u["role"]=="owner" else "/")
  flash("بيانات الدخول غير صحيحة.")
 return render_template("login.html")
@app.route("/logout")
def logout(): session.clear(); return redirect("/")
@app.route("/new",methods=["GET","POST"])
@logged
def new():
 if request.method=="POST":
  f=request.form; p=float(f["price"]); l=f["level"]; amount=fee(p,l)
  db().execute("INSERT INTO ads(user_id,title,city,district,kind,ptype,price,area,phone,description,level,fee) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(session["uid"],f["title"],f["city"],f.get("district",""),f["kind"],f["ptype"],p,float(f.get("area") or 0),f["phone"],f.get("description",""),l,amount)); db().commit()
  flash(f"أرسل الإعلان للمراجعة. الرسوم المحسوبة {amount} د.ل. لم يتم تحصيلها إلكترونياً."); return redirect("/mine")
 return render_template("new.html")
@app.route("/mine")
@logged
def mine(): return render_template("mine.html",ads=db().execute("SELECT * FROM ads WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall())
@app.route("/admin")
@logged
@owner
def admin(): return render_template("admin.html",ads=db().execute("SELECT ads.*,users.username FROM ads JOIN users ON users.id=ads.user_id ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END,id DESC").fetchall())
@app.route("/review/<int:i>",methods=["POST"])
@logged
@owner
def review(i):
 s=request.form["status"]
 if s not in ("approved","rejected"): abort(400)
 db().execute("UPDATE ads SET status=?,note=? WHERE id=?",(s,request.form.get("note",""),i)); db().commit(); flash("تم تحديث الإعلان."); return redirect("/admin")
@app.route("/health")
def health(): return {"status":"ok"}
@app.errorhandler(403)
def forbidden(e): return "هذه الصفحة خاصة بالمالك الرئيسي.",403
if __name__=="__main__": init(); app.run(host="127.0.0.1",port=int(os.environ.get("PORT",5000)))
