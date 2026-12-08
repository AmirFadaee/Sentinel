
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.routes import router

app = FastAPI(
    title="Sentinel Security API",
    description="REST API for Linux security monitoring and threat detection.",
    version="1.0.0"
)

app.include_router(
    router,
    prefix="/api/v1",
    tags=["Sentinel"]
)


@app.get("/")
def root():
    return {
        "name": "Sentinel",
        "version": "1.0.0",
        "message": "Sentinel Security Monitoring API is running."
    }


FRONTEND_DIR = Path(__file__).resolve().parents[3] / "frontend"

app.mount(
    "/dashboard",
    StaticFiles(directory=FRONTEND_DIR, html=True),
    name="dashboard"
)
