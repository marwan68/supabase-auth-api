import os
from importlib.resources import files

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from api import router
from provider import lifespan

app = FastAPI(
    title="Supabase Auth API",
    version="1.0.0",
    description="Create an account and log in. Select **Authorize** and paste your `access_token` to try the locked routes.",
    openapi_tags=[{"name": tag} for tag in ("Authentication", "Protected", "Public")],
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)
app.include_router(router)

# Serve Swagger locally so the interactive docs also work offline.
assets = files("swagger_ui").joinpath("static")
app.mount("/swagger", StaticFiles(directory=str(assets)), name="swagger")


@app.get("/docs", include_in_schema=False)
def docs():
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title="Supabase Auth API · Swagger UI",
        swagger_js_url="/swagger/swagger-ui-bundle.js",
        swagger_css_url="/swagger/swagger-ui.css",
        swagger_favicon_url="/swagger/favicon-32x32.png",
        swagger_ui_parameters={"defaultModelsExpandDepth": -1, "validatorUrl": None},
    )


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
    return JSONResponse(
        {"error": exc.detail}, status_code=exc.status_code, headers=exc.headers
    )


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")))
