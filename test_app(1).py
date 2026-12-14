import unittest, tempfile, threading, urllib.request, urllib.parse, urllib.error, http.cookiejar, re, time
from pathlib import Path
import app
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); app.DB=Path(cls.tmp.name)/'test.db'; app.init()
        with app.db() as c: c.execute('INSERT INTO users(email,password,role) VALUES(?,?,?)',('admin@example.com',app.password_hash('AdminPassword123!'),'admin'))
        cls.server=app.ThreadingHTTPServer(('127.0.0.1',0),app.Handler); threading.Thread(target=cls.server.serve_forever,daemon=True).start(); cls.base='http://127.0.0.1:'+str(cls.server.server_port)
    @classmethod
    def tearDownClass(cls): cls.server.shutdown(); cls.server.server_close(); cls.tmp.cleanup()
    def client(self): return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def request(self,client,path,data=None):
        try:
            with client.open(self.base+path,None if data is None else urllib.parse.urlencode(data).encode()) as r: return r.status,r.read().decode()
        except urllib.error.HTTPError as e: return e.code,e.read().decode()
    def submit(self,cl,path,data):
        status,body=self.request(cl,path); data['csrf']=re.search(r'name="csrf" value="([^"]+)"',body)[1]; return self.request(cl,path,data)
    def test_01_hash(self):
        a=app.password_hash('secret'); self.assertTrue(app.verify('secret',a)); self.assertFalse(app.verify('wrong',a)); self.assertNotEqual(a,app.password_hash('secret'))
    def test_02_totp_vector(self): self.assertEqual(app.otp_code('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',1),'287082')
    def test_03_full_flow(self):
        user=self.client(); admin=self.client(); pw='UserPassword123!'
        self.assertEqual(self.submit(user,'/register',{'email':'user@example.com','password':pw})[0],200)
        self.assertEqual(self.submit(user,'/login',{'email':'user@example.com','password':pw})[0],200)
        self.assertEqual(self.request(user,'/users')[0],403); self.assertEqual(self.request(user,'/audit')[0],403)
        self.assertEqual(self.request(user,'/logout',{'csrf':'fake'})[0],403)
        self.assertEqual(self.submit(admin,'/login',{'email':'admin@example.com','password':'AdminPassword123!'})[0],200)
        self.assertEqual(self.request(admin,'/users')[0],200)
        with app.db() as c: uid=c.execute('SELECT id FROM users WHERE email=?',('user@example.com',)).fetchone()[0]
        self.assertEqual(self.submit(admin,'/users',{'uid':uid,'role':'manager','active':'1'})[0],200)
        self.assertIn('Welcome back',self.request(user,'/')[1]); self.submit(user,'/login',{'email':'user@example.com','password':pw})
        self.assertEqual(self.request(user,'/audit')[0],200); self.assertEqual(self.request(user,'/users')[0],403)
        status,body=self.request(user,'/security'); secret=re.search(r'name="secret" value="([^"]+)"',body)[1]; csrf=re.search(r'name="csrf" value="([^"]+)"',body)[1]; step=int(time.time())//30
        self.assertEqual(self.request(user,'/security',{'csrf':csrf,'action':'enable','secret':secret,'password':pw,'code':app.otp_code(secret,step-1)})[0],200)
        self.submit(user,'/logout',{} ) if False else None
        self.request(user,'/logout',{'csrf':re.search(r'name="csrf" value="([^"]+)"',self.request(user,'/')[1])[1]})
        self.assertIn('Verify your identity',self.submit(user,'/login',{'email':'user@example.com','password':pw})[1]); self.assertIn('Welcome back',self.request(user,'/users')[1])
        self.assertEqual(self.submit(user,'/otp',{'code':app.otp_code(secret,step-1)})[0],401)
        self.assertIn('Security overview',self.submit(user,'/otp',{'code':app.otp_code(secret,step)})[1])
        self.assertEqual(self.request(admin,'/audit')[0],200)
    def test_04_lockout(self):
        cl=self.client(); self.submit(cl,'/register',{'email':'locked@example.com','password':'LongPassword123!'})
        for _ in range(5): self.assertEqual(self.submit(cl,'/login',{'email':'locked@example.com','password':'wrong'})[0],401)
        self.assertEqual(self.submit(cl,'/login',{'email':'locked@example.com','password':'LongPassword123!'})[0],401)
if __name__=='__main__': unittest.main(verbosity=2)
