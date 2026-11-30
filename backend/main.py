import os, datetime as dt
import bcrypt, jwt
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, Float, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, Session

load_dotenv()
SECRET = os.environ["SECRET_KEY"]
engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(50), unique=True, nullable=False)
    pw = Column(String(100), nullable=False)
    role = Column(String(10), default="user")

class Category(Base):
    __tablename__ = "categories"
    id = Column(Integer, primary_key=True)
    name = Column(String(80), unique=True, nullable=False)

class Product(Base):
    __tablename__ = "products"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    price = Column(Float, nullable=False)
    category_id = Column(Integer, ForeignKey("categories.id"), nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)

Base.metadata.create_all(engine)

class Cred(BaseModel):
    username: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=8, max_length=72)
class CatIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
class ProdIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: float = Field(ge=0, le=1e9)
    category_id: int

app = FastAPI(title="API nhom")
app.add_middleware(CORSMiddleware, allow_origins=[os.environ.get("APP_ORIGIN", "http://localhost")],
                   allow_headers=["Authorization", "Content-Type"], allow_methods=["*"])
bearer = HTTPBearer(auto_error=False)

def db():
    s = SessionLocal()
    try: yield s
    finally: s.close()

def me(c: HTTPAuthorizationCredentials = Depends(bearer), s: Session = Depends(db)) -> User:
    try:
        uid = jwt.decode(c.credentials, SECRET, algorithms=["HS256"])["sub"]
        u = s.get(User, int(uid))
    except Exception:
        u = None
    if not u: raise HTTPException(401, "Chưa đăng nhập")
    return u

def admin(u: User = Depends(me)) -> User:
    if u.role != "admin": raise HTTPException(403, "Cần quyền admin")
    return u

@app.get("/health")
def health(): return {"ok": True}

@app.post("/register", status_code=201)
def register(d: Cred, s: Session = Depends(db)):
    if s.query(User).filter_by(username=d.username).first(): raise HTTPException(409, "Tên đã tồn tại")
    role = "admin" if s.query(User).count() == 0 else "user"   # người đăng ký đầu tiên = admin
    s.add(User(username=d.username, role=role, pw=bcrypt.hashpw(d.password.encode(), bcrypt.gensalt()).decode()))
    s.commit(); return {"role": role}

@app.post("/login")
def login(d: Cred, s: Session = Depends(db)):
    u = s.query(User).filter_by(username=d.username).first()
    if not u or not bcrypt.checkpw(d.password.encode(), u.pw.encode()): raise HTTPException(401, "Sai tên hoặc mật khẩu")
    t = jwt.encode({"sub": str(u.id), "exp": dt.datetime.utcnow() + dt.timedelta(hours=8)}, SECRET, algorithm="HS256")
    return {"token": t, "role": u.role, "username": u.username}

# ---- Danh mục: ai đăng nhập cũng xem; chỉ admin thêm/xóa
@app.get("/categories")
def cats(_: User = Depends(me), s: Session = Depends(db)):
    return [{"id": c.id, "name": c.name} for c in s.query(Category).order_by(Category.name)]

@app.post("/categories", status_code=201)
def cat_add(d: CatIn, _: User = Depends(admin), s: Session = Depends(db)):
    if s.query(Category).filter_by(name=d.name).first(): raise HTTPException(409, "Danh mục đã tồn tại")
    c = Category(name=d.name); s.add(c); s.commit(); return {"id": c.id}

@app.put("/categories/{cid}")
def cat_edit(cid: int, d: CatIn, _: User = Depends(admin), s: Session = Depends(db)):
    c = s.get(Category, cid)
    if not c: raise HTTPException(404)
    c.name = d.name; s.commit(); return {"ok": True}

@app.delete("/categories/{cid}")
def cat_del(cid: int, _: User = Depends(admin), s: Session = Depends(db)):
    c = s.get(Category, cid)
    if not c: raise HTTPException(404)
    if s.query(Product).filter_by(category_id=cid).count(): raise HTTPException(400, "Danh mục còn sản phẩm")
    s.delete(c); s.commit(); return {"ok": True}

# ---- Sản phẩm: admin sửa/xóa tất cả; user chỉ sửa/xóa của mình
@app.get("/products")
def prods(q: str = "", page: int = Query(1, ge=1), size: int = Query(5, ge=1, le=50),
          _: User = Depends(me), s: Session = Depends(db)):
    qs = s.query(Product, Category.name).join(Category).filter(Product.name.ilike(f"%{q}%"))
    total = qs.count()
    rows = qs.order_by(Product.id.desc()).offset((page - 1) * size).limit(size).all()
    return {"total": total, "items": [{"id": p.id, "name": p.name, "price": p.price, "category": cn,
            "category_id": p.category_id, "owner_id": p.owner_id} for p, cn in rows]}

def own(pid, u, s):
    p = s.get(Product, pid)
    if not p: raise HTTPException(404)
    if u.role != "admin" and p.owner_id != u.id: raise HTTPException(403, "Không phải sản phẩm của bạn")
    return p

@app.post("/products", status_code=201)
def prod_add(d: ProdIn, u: User = Depends(me), s: Session = Depends(db)):
    if not s.get(Category, d.category_id): raise HTTPException(400, "Danh mục không tồn tại")
    p = Product(**d.model_dump(), owner_id=u.id); s.add(p); s.commit(); return {"id": p.id}

@app.put("/products/{pid}")
def prod_edit(pid: int, d: ProdIn, u: User = Depends(me), s: Session = Depends(db)):
    p = own(pid, u, s)
    p.name, p.price, p.category_id = d.name, d.price, d.category_id; s.commit(); return {"ok": True}

@app.delete("/products/{pid}")
def prod_del(pid: int, u: User = Depends(me), s: Session = Depends(db)):
    s.delete(own(pid, u, s)); s.commit(); return {"ok": True}
