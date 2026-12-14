import os

import uvicorn
from fastapi import FastAPI

from provider import lifespan

app = FastAPI(title="Supabase Auth API", lifespan=lifespan)


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")))
