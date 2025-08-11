from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Datos de conexión
USER = "deyvid"
PASSWORD = "4041"
HOST = "localhost"
DB = "usuarios_web"

URL = f"mysql+pymysql://{USER}:{PASSWORD}@{HOST}/{DB}"

engine = create_engine(URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
