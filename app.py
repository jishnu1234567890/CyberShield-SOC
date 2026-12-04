"""Local SOC dashboard using only Python's standard library."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse
import json, sqlite3, webbrowser, threading
from engine import parse, detect, spray
ROOT=Path(__file__).resolve().parent
DB=ROOT/'incidents.db'
def connection():
    c=sqlite3.connect(DB); c.execute('CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, status TEXT, note TEXT)'); return c
class Handler(BaseHTTPRequestHandler):
    def reply(self,data,kind='application/json',status=200):
        body=json.dumps(data).encode() if kind=='application/json' else data
        self.send_response(status); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        path=urlparse(self.path).path
        if path=='/': self.reply((ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        elif path in ('/style.css','/dashboard.js'):
            self.reply((ROOT/path[1:]).read_bytes(), 'text/css' if path.endswith('css') else 'text/javascript')
        elif path=='/scenario': self.reply({'csv':(ROOT/'scenario.csv').read_text()})
        elif path=='/sample': self.reply({'csv':(ROOT/'sample.csv').read_text()})
        else: self.reply({'error':'Not found'},status=404)
    def do_POST(self):
        try:
            if self.headers.get('Origin') not in (None,'http://127.0.0.1:8765'): raise ValueError('Invalid origin')
            n=int(self.headers.get('Content-Length',0))
            if not 0<n<=2_000_000: raise ValueError('Request must be under 2 MB')
            d=json.loads(self.rfile.read(n)); path=urlparse(self.path).path
            if path=='/analyze':
                k=int(d.get('threshold',5)); m=int(d.get('minutes',10))
                if not 2<=k<=100 or not 1<=m<=1440: raise ValueError('Invalid rule settings')
                rows=parse(d['csv']); alerts=sorted(detect(rows,k,m)+spray(rows,m),key=lambda a:a['timestamp'])
                with connection() as c:
                    for a in alerts:
                        saved=c.execute('SELECT status,note FROM cases WHERE id=?',(a['id'],)).fetchone()
                        a['status'],a['note']=saved or ('Open','')
                self.reply({'total':len(rows),'failed':sum(r['status']=='failed' for r in rows),'alerts':alerts,'events':[dict(r,timestamp=r['timestamp'].isoformat()) for r in rows]})
            elif path=='/case':
                if d['status'] not in ('Open','Investigating','Closed'): raise ValueError('Invalid status')
                with connection() as c: c.execute('INSERT OR REPLACE INTO cases VALUES (?,?,?)',(d['id'],d['status'],str(d['note'])[:4000]))
                self.reply({'ok':True})
            else: self.reply({'error':'Not found'},status=404)
        except (ValueError,KeyError,TypeError) as e: self.reply({'error':str(e)},status=400)
if __name__=='__main__':
    server=HTTPServer(('127.0.0.1',8765),Handler)
    print('CyberShield running at http://127.0.0.1:8765 — Ctrl+C to stop')
    threading.Timer(0.5,lambda:webbrowser.open('http://127.0.0.1:8765')).start()
    try: server.serve_forever()
    except KeyboardInterrupt: server.server_close()
