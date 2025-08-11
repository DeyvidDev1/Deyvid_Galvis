from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field
from typing import Annotated
from dotenv import load_dotenv
import os
import re
import requests

from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.exc import IntegrityError

from passlib.context import CryptContext  # ✅ Para encriptar contraseñas

# Cargar variables de entorno
load_dotenv()
RECAPTCHA_SECRET_KEY = os.getenv("RECAPTCHA_SECRET_KEY")

# Configurar base de datos
DATABASE_URL = "mysql+pymysql://deyvid:4041@localhost/usuarios_web"
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

# Configurar encriptación
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

# Modelo de la tabla en SQLAlchemy
class Usuario(Base):
    __tablename__ = "usuarios"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False)
    password = Column(String(255), nullable=False)

# Crear tabla si no existe
Base.metadata.create_all(bind=engine)

# App FastAPI
app = FastAPI()

# CORS para permitir frontend local
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5500"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Modelo de entrada desde frontend
class UserInput(BaseModel):
    email: EmailStr
    password: Annotated[str, Field(min_length=6)]
    recaptcha_token: str

# Verificación de reCAPTCHA
def verificar_recaptcha(token: str):
    url = "https://www.google.com/recaptcha/api/siteverify"
    data = {"secret": RECAPTCHA_SECRET_KEY, "response": token}
    res = requests.post(url, data=data).json()
    if not res.get("success"):
        raise HTTPException(status_code=400, detail="❌ Falló la verificación reCAPTCHA")

# Validar contraseña segura
def validar_password(password: str):
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise HTTPException(status_code=400, detail="❌ La contraseña debe tener letras y números")

# Ruta: Registro
@app.post("/register")
def registrar(user: UserInput):
    verificar_recaptcha(user.recaptcha_token)
    validar_password(user.password)

    hashed_pw = hash_password(user.password)  # ✅ Encriptar antes de guardar

    db = SessionLocal()
    nuevo_usuario = Usuario(email=user.email, password=hashed_pw)

    try:
        db.add(nuevo_usuario)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="❌ El correo ya está registrado")
    finally:
        db.close()

    return {"mensaje": "✅ Registro exitoso"}

# Ruta: Login
@app.post("/login")
def login(user: UserInput):
    verificar_recaptcha(user.recaptcha_token)

    db = SessionLocal()
    usuario = db.query(Usuario).filter_by(email=user.email).first()
    db.close()

    if not usuario:
        raise HTTPException(status_code=401, detail="❌ Usuario no registrado")

    if not verify_password(user.password, usuario.password):  # ✅ Comparar encriptado
        raise HTTPException(status_code=401, detail="❌ Contraseña incorrecta")

    return {"mensaje": "✅ Inicio de sesión exitoso"}
