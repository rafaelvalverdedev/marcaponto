import os, re, hmac, hashlib, secrets
from datetime import datetime, date, timedelta
from zoneinfo import ZoneInfo
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from supabase import create_client

TZ = ZoneInfo("America/Bahia")
SEQ = ["entrada", "saida_almoco", "volta_almoco", "saida"]
db = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SERVICE_KEY"])
signer = URLSafeTimedSerializer(os.environ["SECRET_KEY"])
app = FastAPI()


def cpf_ok(c: str) -> bool:
    if len(c) != 11 or not c.isdigit() or c == c[0] * 11:
        return False
    for n in (9, 10):
        s = sum(int(c[i]) * (n + 1 - i) for i in range(n))
        if (s * 10 % 11) % 10 != int(c[n]):
            return False
    return True


def hpin(pin, salt=None):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${h}"


def vpin(pin, stored):
    return hmac.compare_digest(hpin(pin, stored.split("$")[0]), stored)


def me(authorization: str = Header("")):
    try:
        cpf = signer.loads(authorization.removeprefix("Bearer "), max_age=12 * 3600)
    except (BadSignature, SignatureExpired):
        raise HTTPException(401, "Sessão expirada")
    r = db.table("users").select("*").eq("cpf", cpf).eq("ativo", True).execute().data
    if not r:
        raise HTTPException(401, "Acesso removido")
    return r[0]


def gestor(u=Depends(me)):
    if u["role"] != "gestor":
        raise HTTPException(403, "Apenas gestor")
    return u


def buscar(cpf, d1: date, d2: date):
    a = datetime.combine(d1, datetime.min.time(), TZ).isoformat()
    b = datetime.combine(d2 + timedelta(days=1), datetime.min.time(), TZ).isoformat()
    return (db.table("registros").select("tipo,ts").eq("cpf", cpf)
            .gte("ts", a).lt("ts", b).order("ts").execute().data)


class Login(BaseModel):
    cpf: str
    pin: str


@app.post("/api/login")
def login(b: Login):
    cpf = re.sub(r"\D", "", b.cpf)
    if not cpf_ok(cpf) or not re.fullmatch(r"\d{4,6}", b.pin):
        raise HTTPException(400, "CPF ou PIN inválido")
    r = db.table("users").select("*").eq("cpf", cpf).eq("ativo", True).execute().data
    if not r:
        raise HTTPException(403, "CPF não cadastrado")
    u, primeiro = r[0], False
    if not u["pin_hash"]:  # primeiro acesso: o PIN digitado passa a valer
        db.table("users").update({"pin_hash": hpin(b.pin)}).eq("cpf", cpf).execute()
        primeiro = True
    elif not vpin(b.pin, u["pin_hash"]):
        raise HTTPException(403, "PIN incorreto")
    return {"token": signer.dumps(cpf), "nome": u["nome"], "role": u["role"], "primeiro": primeiro}


def _hoje(u):
    h = datetime.now(TZ).date()
    regs = buscar(u["cpf"], h, h)
    return {"registros": regs, "proximo": SEQ[len(regs)] if len(regs) < 4 else None}


@app.get("/api/hoje")
def hoje(u=Depends(me)):
    return _hoje(u)


@app.post("/api/ponto")
def ponto(u=Depends(me)):
    n = len(_hoje(u)["registros"])
    if n >= 4:
        raise HTTPException(400, "Os 4 registros de hoje já foram feitos")
    try:
        db.table("registros").insert({"cpf": u["cpf"], "tipo": SEQ[n]}).execute()
    except Exception:
        raise HTTPException(409, "Registro já feito. Atualize a tela.")
    return _hoje(u)


@app.get("/api/relatorio")
def relatorio(inicio: date, fim: date, cpf: str | None = None, u=Depends(me)):
    alvo = u["cpf"]
    if cpf and cpf != alvo:
        if u["role"] != "gestor":
            raise HTTPException(403, "Apenas gestor")
        alvo = cpf
    dias = {}
    for r in buscar(alvo, inicio, fim):
        t = datetime.fromisoformat(r["ts"]).astimezone(TZ)
        dias.setdefault(t.date().isoformat(), {})[r["tipo"]] = t
    out, total = [], 0
    for d, m in sorted(dias.items()):
        s = 0
        if "entrada" in m and "saida_almoco" in m:
            s += (m["saida_almoco"] - m["entrada"]).total_seconds()
        if "volta_almoco" in m and "saida" in m:
            s += (m["saida"] - m["volta_almoco"]).total_seconds()
        mins = int(s // 60)
        total += mins
        out.append({"dia": d, "minutos": mins,
                    **{k: (m[k].strftime("%H:%M") if k in m else None) for k in SEQ}})
    return {"dias": out, "total": total}


class NovoUser(BaseModel):
    cpf: str
    nome: str
    role: str = "funcionario"
    ativo: bool = True


@app.get("/api/usuarios")
def usuarios(u=Depends(gestor)):
    return db.table("users").select("cpf,nome,role,ativo").order("nome").execute().data


@app.post("/api/usuarios")
def salvar(b: NovoUser, u=Depends(gestor)):
    cpf = re.sub(r"\D", "", b.cpf)
    if not cpf_ok(cpf) or b.role not in ("funcionario", "gestor") or not b.nome.strip():
        raise HTTPException(400, "Dados inválidos")
    db.table("users").upsert({"cpf": cpf, "nome": b.nome.strip(), "role": b.role, "ativo": b.ativo}).execute()
    return {"ok": True}


@app.post("/api/usuarios/{cpf}/reset-pin")
def reset(cpf: str, u=Depends(gestor)):
    db.table("users").update({"pin_hash": None}).eq("cpf", cpf).execute()
    return {"ok": True}
