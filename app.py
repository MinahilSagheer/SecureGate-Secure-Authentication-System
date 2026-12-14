import base64, getpass, hashlib, hmac, html, os, re, secrets, sqlite3, struct, time, urllib.parse, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from contextlib import contextmanager
DB=Path(os.environ.get('SECUREGATE_DB', str(Path(__file__).with_name('securegate.db'))))
TTL=1800
ROLES={'admin','manager','user'}
@contextmanager
def db():
    c=sqlite3.connect(DB, timeout=10); c.row_factory=sqlite3.Row
    try:
        with c: yield c
    finally: c.close()

def init():
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','manager','user')), otp TEXT, failed INTEGER DEFAULT 0, locked INTEGER DEFAULT 0, active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER, csrf TEXT NOT NULL, stage TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, actor TEXT, event TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS limits(key TEXT PRIMARY KEY, count INTEGER, until INTEGER);
        CREATE TABLE IF NOT EXISTS used_otp(uid INTEGER PRIMARY KEY, step INTEGER);''')
def password_hash(p, salt=None):
    salt=salt or secrets.token_hex(16); return salt+'$'+hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
def verify(p, stored):
    return hmac.compare_digest(password_hash(p,stored.split('$')[0]),stored)
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def audit(c,actor,event,detail=''):
    c.execute('INSERT INTO audit(at,actor,event,detail) VALUES(?,?,?,?)',(int(time.time()),actor,event,detail))
def otp_code(secret,step):
    key=base64.b32decode(secret+'='*((-len(secret))%8)); v=hmac.new(key,struct.pack('>Q',step),hashlib.sha1).digest(); i=v[-1]&15; return f'{(struct.unpack(">I",v[i:i+4])[0]&0x7fffffff)%1000000:06d}'
def check_otp(c,uid,secret,code):
    if not re.fullmatch(r'\d{6}',code): return False
    now=int(time.time())//30
    for step in (now,now-1,now+1):
        if hmac.compare_digest(otp_code(secret,step),code):
            old=c.execute('SELECT step FROM used_otp WHERE uid=?',(uid,)).fetchone()
            if old and old['step']>=step: return False
            c.execute('INSERT OR REPLACE INTO used_otp VALUES(?,?)',(uid,step)); return True
    return False
def esc(x): return html.escape(str(x),quote=True)
def field(name,label,typ='text',extra=''):
    return f'<label>{label}<input name="{name}" type="{typ}" required {extra}></label>'
def form(path,csrf,inside,button):
    return f'<form method="post" action="{path}"><input type="hidden" name="csrf" value="{esc(csrf)}">{inside}<button>{button}</button></form>'
def table(headers,rows):
    return '<div class="tablewrap"><table><thead><tr>'+''.join(f'<th>{esc(h)}</th>' for h in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join(f'<td>{v}</td>' for v in row)+'</tr>' for row in rows)+'</tbody></table></div>'
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send_page(self,title,body,status=200):
        user=self.user; nav=''
        if user and self.session['stage']=='auth':
            nav='<a href="/">Overview</a><a href="/security">Account security</a>'
            if user['role'] in ('admin','manager'): nav+='<a href="/audit">Audit logs</a>'
            if user['role']=='admin': nav+='<a href="/users">User management</a>'
            nav+=form('/logout',self.session['csrf'],'','Sign out')
        else: nav='<a href="/login">Sign in</a><a href="/register">Create account</a>'
        content=f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} | SecureGate</title><link rel="stylesheet" href="/style.css"></head><body><aside><div class="brand">◈ SecureGate</div><small>IDENTITY & ACCESS CONTROL</small><nav>{nav}</nav><footer>Security operations · v1.0</footer></aside><main><header>IDENTITY PLATFORM <span>● Local environment</span></header><h1>{esc(title)}</h1>{body}</main></body></html>'
        self.respond(status,content.encode(),'text/html; charset=utf-8')
    def respond(self,status,body=b'',ctype='text/plain',location=None):
        self.send_response(status); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if getattr(self,'cookie',None): self.send_header('Set-Cookie',self.cookie)
        if location: self.send_header('Location',location)
        self.end_headers(); self.wfile.write(body)
    def redirect(self,path): self.respond(303,location=path)
    def new_session(self,c,uid=None,stage='anon'):
        if self.session: c.execute('DELETE FROM sessions WHERE token=?',(self.session['token'],))
        raw=secrets.token_urlsafe(32); token=digest(raw); csrf=secrets.token_urlsafe(32); expiry=int(time.time())+(TTL if stage=='auth' else 600)
        c.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(token,uid,csrf,stage,expiry)); self.session=c.execute('SELECT * FROM sessions WHERE token=?',(token,)).fetchone()
        self.cookie=f'sg={raw}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL if stage=="auth" else 600}' + ('; Secure' if os.environ.get('SECUREGATE_HTTPS')=='1' else '')
    def load(self,c):
        self.cookie=None; self.session=None; self.user=None; now=int(time.time())
        c.execute('DELETE FROM sessions WHERE expires<=?',(now,))
        match=re.search(r'(?:^|;\s*)sg=([A-Za-z0-9_-]{20,100})(?:;|$)',self.headers.get('Cookie',''))
        if match: self.session=c.execute('SELECT * FROM sessions WHERE token=?',(digest(match[1]),)).fetchone()
        if self.session and self.session['uid']:
            self.user=c.execute('SELECT * FROM users WHERE id=? AND active=1',(self.session['uid'],)).fetchone()
            if not self.user: self.new_session(c)
        if not self.session: self.new_session(c)
    def limit(self,c,key,max_count=10,window=300):
        now=int(time.time()); row=c.execute('SELECT * FROM limits WHERE key=?',(key,)).fetchone()
        if not row or row['until']<=now: c.execute('INSERT OR REPLACE INTO limits VALUES(?,?,?)',(key,1,now+window)); return True
        if row['count']>=max_count: return False
        c.execute('UPDATE limits SET count=count+1 WHERE key=?',(key,)); return True
    def do_GET(self): self.handle_request(False)
    def do_POST(self): self.handle_request(True)
    def handle_request(self,post):
        path=urllib.parse.urlsplit(self.path).path
        if path=='/style.css' and not post: return self.respond(200,Path(__file__).with_name('static').joinpath('style.css').read_bytes(),'text/css')
        with db() as c:
            c.execute('BEGIN IMMEDIATE'); self.load(c); data={}
            if post:
                try:
                    size=int(self.headers.get('Content-Length','0')); assert 0<size<=16384; assert self.headers.get_content_type()=='application/x-www-form-urlencoded'
                    data={k:v[0] for k,v in urllib.parse.parse_qs(self.rfile.read(size).decode(),max_num_fields=20).items()}
                except (ValueError,AssertionError,UnicodeError): return self.send_page('Bad request','Invalid request.',400)
                if not hmac.compare_digest(data.get('csrf',''),self.session['csrf']): return self.send_page('Request denied','Invalid security token.',403)
            self.route(c,path,post,data)
    def route(self,c,path,post,d):
        s=self.session; u=self.user; csrf=s['csrf']; auth=bool(u and s['stage']=='auth'); ip=self.client_address[0]
        def error(msg,status=400): self.send_page('Request unsuccessful',f'<div class="panel">{esc(msg)} <a href="/">Return to dashboard</a></div>',status)
        if path in ('/login','/register'):
            if auth: return self.redirect('/')
            reg=path=='/register'; title='Create your account' if reg else 'Welcome back'
            if not post: return self.send_page(title,'<section class="panel narrow"><p>Secure access to the identity platform.</p>'+form(path,csrf,field('email','Email address','email','maxlength="254"')+field('password','Password','password','maxlength="128" autocomplete="'+('new-password' if reg else 'current-password')+'"'), 'Create account' if reg else 'Sign in')+'</section>')
            email=d.get('email','').strip().lower(); pw=d.get('password',''); now=int(time.time())
            if not self.limit(c,path+':'+ip,15): return error('Too many requests. Try again later.',429)
            if len(pw)>128 or len(email)>254: return error('Invalid credentials.')
            if reg:
                if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(pw)<12: return error('Use a valid email and a password of at least 12 characters.')
                try: c.execute('INSERT INTO users(email,password,role) VALUES(?,?,?)',(email,password_hash(pw),'user'))
                except sqlite3.IntegrityError: return error('Unable to create account.')
                audit(c,email,'REGISTER'); return self.redirect('/login')
            row=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
            valid=verify(pw,row['password'] if row else password_hash('dummy-password','0'*32))
            if not row or not valid or not row['active'] or row['locked']>now:
                if row and row['locked']<=now:
                    n=row['failed']+1; c.execute('UPDATE users SET failed=?,locked=? WHERE id=?',(0 if n>=5 else n,now+300 if n>=5 else 0,row['id']))
                audit(c,email,'LOGIN_DENIED'); return error('Invalid credentials or temporarily unavailable account.',401)
            c.execute('UPDATE users SET failed=0,locked=0 WHERE id=?',(row['id'],)); self.new_session(c,row['id'],'otp' if row['otp'] else 'auth'); audit(c,email,'PASSWORD_VERIFIED' if row['otp'] else 'LOGIN_SUCCESS'); return self.redirect('/otp' if row['otp'] else '/')
        if path=='/otp':
            if not u or s['stage']!='otp': return self.redirect('/login')
            if not post: return self.send_page('Verify your identity','<section class="panel narrow">'+form(path,csrf,field('code','Authenticator code','text','inputmode="numeric" maxlength="6"'),'Verify')+'</section>')
            if not self.limit(c,'otp:'+str(u['id']),5) or not check_otp(c,u['id'],u['otp'],d.get('code','')): audit(c,u['email'],'MFA_DENIED'); return error('Invalid code or too many attempts.',401)
            self.new_session(c,u['id'],'auth'); audit(c,u['email'],'LOGIN_SUCCESS','MFA verified'); return self.redirect('/')
        if not auth: return self.redirect('/login')
        if path=='/logout' and post:
            audit(c,u['email'],'LOGOUT'); self.new_session(c); return self.redirect('/login')
        if path=='/' and not post:
            body=f'<p>Welcome, {esc(u["email"])}. Your identity has been authenticated.</p><div class="cards"><article><small>ACCESS LEVEL</small><strong>{esc(u["role"].title())}</strong></article><article><small>MULTI-FACTOR AUTH</small><strong>{"Enabled" if u["otp"] else "Not enabled"}</strong></article><article><small>SESSION</small><strong>Protected</strong></article></div><section class="panel"><h2>Access permissions</h2><p>Account security: allowed</p><p>Audit logs: {"allowed" if u["role"] in ("manager","admin") else "restricted"}</p><p>User administration: {"allowed" if u["role"]=="admin" else "restricted"}</p><a href="/security">Manage account security →</a></section>'; return self.send_page('Security overview',body)
        if path=='/security':
            if post:
                if not self.limit(c,'security:'+str(u['id']),5): return error('Too many attempts.',429)
                if not verify(d.get('password','')[:128],u['password']): return error('Password verification failed.',403)
                if d.get('action')=='enable' and not u['otp']:
                    secret=d.get('secret','')
                    if not re.fullmatch(r'[A-Z2-7]{32}',secret) or not check_otp(c,u['id'],secret,d.get('code','')): return error('Invalid setup code.')
                    c.execute('UPDATE users SET otp=? WHERE id=?',(secret,u['id'])); audit(c,u['email'],'MFA_ENABLED')
                elif d.get('action')=='password':
                    if u['otp'] and not check_otp(c,u['id'],u['otp'],d.get('code','')): return error('Invalid authenticator code.')
                    new=d.get('new_password','')
                    if not 12<=len(new)<=128: return error('Password must contain 12–128 characters.')
                    c.execute('UPDATE users SET password=? WHERE id=?',(password_hash(new),u['id'])); audit(c,u['email'],'PASSWORD_CHANGED')
                else: return error('Invalid action.')
                c.execute('DELETE FROM sessions WHERE uid=?',(u['id'],)); self.new_session(c,u['id'],'auth'); return self.redirect('/security')
            body='<section class="panel narrow"><h2>Multi-factor authentication</h2>'
            if u['otp']: body+='<p>Authenticator protection is enabled.</p>'
            else:
                secret=base64.b32encode(secrets.token_bytes(20)).decode(); body+='<p>Add a time-based account manually in your authenticator app using this setup key:</p><code>'+secret+'</code>'+form(path,csrf,'<input type="hidden" name="action" value="enable"><input type="hidden" name="secret" value="'+secret+'">'+field('password','Current password','password')+field('code','Authenticator code','text','maxlength="6"'),'Enable MFA')
            body+='</section><section class="panel narrow"><h2>Change password</h2>'+form(path,csrf,'<input type="hidden" name="action" value="password">'+field('password','Current password','password')+field('new_password','New password','password','minlength="12" maxlength="128"')+(field('code','Authenticator code','text','maxlength="6"') if u['otp'] else ''),'Update password')+'</section>'; return self.send_page('Account security',body)
        if path in ('/users','/audit'):
            if u['role'] not in ({'admin'} if path=='/users' else {'admin','manager'}): audit(c,u['email'],'ACCESS_DENIED',path); return error('Your role does not permit this action.',403)
            if path=='/audit' and not post:
                rows=c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 200').fetchall(); return self.send_page('Audit trail','<section class="panel"><p>Most recent 200 security events.</p>'+table(['Time (UTC)','Actor','Event','Details'],[[esc(time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(r['at']))),esc(r['actor']),esc(r['event']),esc(r['detail'])] for r in rows])+'</section>')
            if path=='/users':
                if post:
                    target=c.execute('SELECT * FROM users WHERE id=?',(d.get('uid',''),)).fetchone(); role=d.get('role',''); active=d.get('active','')
                    if not target or target['id']==u['id'] or role not in ROLES or active not in ('0','1'): return error('Invalid change; your own account cannot be modified.')
                    c.execute('UPDATE users SET role=?,active=? WHERE id=?',(role,int(active),target['id'])); c.execute('DELETE FROM sessions WHERE uid=?',(target['id'],)); audit(c,u['email'],'USER_UPDATED',f'{target["email"]}: {role}, active={active}'); return self.redirect('/users')
                rows=c.execute('SELECT * FROM users ORDER BY id').fetchall(); output=[]
                for r in rows:
                    controls='Current account' if r['id']==u['id'] else form(path,csrf,f'<input type="hidden" name="uid" value="{r["id"]}"><select name="role">'+''.join(f'<option {"selected" if x==r["role"] else ""}>{x}</option>' for x in sorted(ROLES))+'</select><select name="active"><option value="1" '+('selected' if r['active'] else '')+'>Active</option><option value="0" '+('selected' if not r['active'] else '')+'>Disabled</option></select>','Save')
                    output.append([esc(r['email']),esc(r['role']), 'Active' if r['active'] else 'Disabled', 'Enabled' if r['otp'] else 'Off',controls])
                return self.send_page('User management','<section class="panel">'+table(['Email','Role','Status','MFA','Actions'],output)+'</section>')
        return error('Page not found.',404)

def main():
    init()
    if len(sys.argv)>1 and sys.argv[1]=='create-admin':
        email=input('Admin email: ').strip().lower(); p=getpass.getpass('Password (12+ characters): ')
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or not 12<=len(p)<=128: raise SystemExit('Invalid email or password.')
        with db() as c: c.execute('INSERT INTO users(email,password,role) VALUES(?,?,?)',(email,password_hash(p),'admin')); audit(c,email,'ADMIN_CREATED')
        print('Admin created.'); return
    print('SecureGate running at http://127.0.0.1:8000'); ThreadingHTTPServer(('127.0.0.1',8000),Handler).serve_forever()
if __name__=='__main__': main()
