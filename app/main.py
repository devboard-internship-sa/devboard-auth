from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy import select
from app.database import get_db
from app.routers import auth

app = FastAPI(title="DevBoard Auth")

app.include_router(auth.router)


@app.get("/")
def read_root():
    return {"message": "DevBoard Auth Microservice Running"}


