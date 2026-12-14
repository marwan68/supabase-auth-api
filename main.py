import os

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from api import router
from provider import lifespan

app = FastAPI(title="Supabase Auth API", lifespan=lifespan)
app.include_router(router)


@app.middleware("http")
async def prevent_caching(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(("/auth/", "/protected/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def invalid_body(request: Request, exc: RequestValidationError):
    return JSONResponse({"error": "Email and password are required"}, status_code=400)


@app.exception_handler(HTTPException)
async def api_error(request: Request, exc: HTTPException):
    if exc.status_code == 401:
        exc.headers = {"WWW-Authenticate": "Bearer"}
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")))
