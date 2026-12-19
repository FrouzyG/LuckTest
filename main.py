import os, re, secrets, sqlite3, hashlib, time
from pathlib import Path
from contextlib import contextmanager, asynccontextmanager
from threading import Lock, BoundedSemaphore
from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse

URL = os.getenv('DATABASE_URL')
RENDER = bool(os.getenv('RENDER'))
if RENDER and not URL:
    raise RuntimeError('Подключите DATABASE_URL')
if URL:
    import psycopg
    from psycopg.rows import dict_row

@contextmanager
def database():
    if URL:
        db = psycopg.connect(URL, row_factory=dict_row, connect_timeout=10)
    else:
        db = sqlite3.connect('local.sqlite')
        db.row_factory = sqlite3.Row
    def sql(text, *values):
        return db.execute(text.replace('?', '%s') if URL else text, values)
    try:
        with db:
            yield sql
    finally:
        db.close()

@asynccontextmanager
async def startup(app):
    with database() as sql:
        sql('''CREATE TABLE IF NOT EXISTS players(
            handle TEXT PRIMARY KEY, nick TEXT NOT NULL, salt TEXT NOT NULL, digest TEXT NOT NULL,
            streak INTEGER DEFAULT 0, debut INTEGER, best INTEGER, updated BIGINT DEFAULT 0)''')
        # Migrate existing accounts once. A null marker denotes an unmigrated row.
        if not URL:
            sql('BEGIN IMMEDIATE')
            columns={r['name'] for r in sql('PRAGMA table_info(players)')}
        for field in ('completed INTEGER NOT NULL DEFAULT 0','best_attempt INTEGER','legacy INTEGER'):
            if URL:
                sql('ALTER TABLE players ADD COLUMN IF NOT EXISTS '+field)
            elif field.split()[0] not in columns:
                sql('ALTER TABLE players ADD COLUMN '+field)
        sql('''UPDATE players SET legacy=CASE WHEN debut IS NULL THEN 0 ELSE 1 END,
               best_attempt=CASE WHEN best IS NOT NULL AND (debut IS NULL OR best=debut) THEN 1 END
               WHERE legacy IS NULL''')
        sql('CREATE INDEX IF NOT EXISTS players_best_idx ON players(best)')
        sql('CREATE INDEX IF NOT EXISTS players_debut_idx ON players(debut)')
        sql('CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, handle TEXT REFERENCES players, expires BIGINT)')
    yield

app = FastAPI(lifespan=startup, docs_url=None, redoc_url=None, openapi_url=None)

@app.exception_handler(HTTPException)
async def error(request, exc):
    return JSONResponse({'error':exc.detail}, status_code=exc.status_code)

@app.middleware('http')
async def guard(req: Request, call_next):
    if req.method == 'POST':
        if req.headers.get('content-type') != 'application/json' or req.headers.get('sec-fetch-site','same-origin') != 'same-origin':
            return JSONResponse({'error':'Недопустимый запрос'},403)
        if not req.headers.get('content-length','').isdigit() or int(req.headers['content-length'])>2048:
            return JSONResponse({'error':'Слишком длинные данные'},413)
    response = await call_next(req)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Frame-Options']='DENY'
    return response

@app.get('/')
def home():
    return FileResponse(Path(__file__).with_name('LuckTest.html'), media_type='text/html')

def token(value):
    return hashlib.sha256(value.encode()).hexdigest()

def current(req, sql):
    row=sql('SELECT handle FROM sessions WHERE token=? AND expires>?',token(req.cookies.get('luck','')),int(time.time())).fetchone()
    return row['handle'] if row else None

def state(sql,handle):
    ranked='''WITH ranked AS (SELECT nick,handle,streak,debut,best,completed,best_attempt,legacy,
      CASE WHEN legacy=1 AND best>debut THEN 1 ELSE 0 END AS since_update,
      rank() OVER(ORDER BY debut DESC NULLS LAST) AS debut_rank,
      rank() OVER(ORDER BY best DESC NULLS LAST) AS best_rank FROM players) '''
    me=sql(ranked+'SELECT * FROM ranked WHERE handle=?',handle).fetchone() if handle else None
    data={'me':dict(me) if me else None}
    for key in ('debut','best'):
        extra=',debut,best,debut_rank,best_rank,completed,best_attempt,legacy'
        data[key]=[dict(r) for r in sql(ranked+f'''SELECT nick,{key} AS score,{key}_rank AS place{extra}
          FROM ranked WHERE {key} IS NOT NULL ORDER BY {key} DESC,handle LIMIT 100''')]
    return data

@app.get('/state')
def get_state(req:Request):
    with database() as sql:
        return state(sql,current(req,sql))

limits={}
lock=Lock()
slots=BoundedSemaphore(2)

@app.post('/signup')
@app.post('/login')
def auth(req:Request, response:Response, body:dict):
    ip=req.client.host if req.client else 'unknown'
    now=int(time.time())
    with lock:
        for addr in [a for a in limits if limits[a][0]<=now]:
            del limits[addr]
        counter=limits.setdefault(ip,[now+60,0])
        counter[1]+=1
        if counter[1]>15:
            raise HTTPException(429,'Попробуй через минуту')
    nick, password=body.get('nick'),body.get('password')
    if not isinstance(nick,str) or not re.fullmatch('[A-Za-zА-Яа-яЁё0-9_]{3,20}',nick.strip()):
        raise HTTPException(400,'Ник от 3 до 20 символов. Используй буквы, цифры и _')
    if not isinstance(password,str) or not 8<=len(password)<=128:
        raise HTTPException(400,'Пароль от 8 до 128 символов')
    nick=nick.strip()
    handle=nick.lower()
    with slots, database() as sql:
        user=sql('SELECT salt,digest FROM players WHERE handle=?',handle).fetchone()
        salt=user['salt'] if user else secrets.token_hex(16)
        digest=hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=32768,r=8,p=3,maxmem=67108864).hex()
        if req.url.path=='/signup':
            if not sql('INSERT INTO players(handle,nick,salt,digest,legacy) VALUES(?,?,?,?,0) ON CONFLICT DO NOTHING RETURNING nick',handle,nick,salt,digest).fetchone():
                raise HTTPException(409,'Этот ник занят')
        elif not user or not secrets.compare_digest(user['digest'],digest):
            raise HTTPException(401,'Неверный ник или пароль')
        key=secrets.token_hex(32)
        sql('DELETE FROM sessions WHERE expires<=? OR token=?',now,token(req.cookies.get('luck','')))
        sql('INSERT INTO sessions VALUES(?,?,?)',token(key),handle,now+2592000)
        response.set_cookie('luck',key,max_age=2592000,httponly=True,secure=RENDER,samesite='lax')
        return state(sql,handle)

@app.post('/logout')
def logout(req:Request,response:Response):
    with database() as sql:
        sql('DELETE FROM sessions WHERE token=?',token(req.cookies.get('luck','')))
        response.delete_cookie('luck')
        return state(sql,None)

@app.post('/play')
def play(req:Request, quick:bool=False):
    with database() as sql:
        old=sql('''SELECT p.handle,p.streak,p.debut,p.best,p.updated,p.completed,p.best_attempt
                   FROM sessions s JOIN players p ON p.handle=s.handle
                   WHERE s.token=? AND s.expires>?''',
                token(req.cookies.get('luck','')),int(time.time())).fetchone()
        if not old:
            raise HTTPException(401,'Войди снова')
        handle=old['handle']
        now=time.time_ns()//1000000
        if now-old['updated']<60:
            raise HTTPException(429,'Подожди мгновение')
        win=bool(secrets.randbelow(2))
        streak=old['streak']+1 if win else 0
        first=old['debut'] is None
        debut=old['streak'] if first and not win else old['debut']
        best=max(streak,old['best'] or 0)
        attempt=old['completed']+1
        completed=old['completed'] if win else attempt
        best_attempt=attempt if old['best'] is None or best>old['best'] else old['best_attempt']
        if not sql('UPDATE players SET streak=?,debut=?,best=?,completed=?,best_attempt=?,updated=? WHERE handle=? AND updated=? RETURNING nick',
                   streak,debut,best,completed,best_attempt,now,handle,old['updated']).fetchone():
            raise HTTPException(409,'Серия изменилась в другой вкладке. Обнови страницу.')
        if quick:
            me=sql('''SELECT nick,handle,streak,debut,best,completed,best_attempt,legacy,
                CASE WHEN legacy=1 AND best>debut THEN 1 ELSE 0 END AS since_update,
                1+(SELECT count(*) FROM players WHERE debut>?) AS debut_rank,
                1+(SELECT count(*) FROM players WHERE best>?) AS best_rank
                FROM players WHERE handle=?''',debut,best,handle).fetchone()
            return dict(me=dict(me),win=win,previous=old['streak'],first=first)
        return dict(state(sql,handle),win=win,previous=old['streak'],first=first)
