from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config.settings import settings
from app.routers import auth

app = FastAPI(title="DevBoard Auth")

origins = [settings.DEVBOARD_EMAIL_URL, settings.DEVBOARD_ISSUE_TRACKER_URL]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)


@app.get("/")
def read_root():
    return {"message": "DevBoard Auth Microservice Running"}
