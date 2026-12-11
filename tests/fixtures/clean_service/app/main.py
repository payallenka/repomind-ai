import asyncio
import hmac
import os
import time

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from openai import AsyncOpenAI

from app.db import find_notes, notes_for_user

app = FastAPI()
client = AsyncOpenAI(api_key=os.environ["OPENAI_API_KEY"], timeout=20)


def current_user(x_token: str = Header()) -> str:
    if not hmac.compare_digest(x_token, os.environ["API_TOKEN"]):
        raise HTTPException(status_code=401)
    return "owner"


@app.get("/health")
async def health():
    await asyncio.sleep(0)
    return {"status": "ok"}


@app.get("/notes")
async def notes(user: str = Depends(current_user)):
    return notes_for_user(user)


@app.get("/search")
async def search(term: str, user: str = Depends(current_user)):
    return find_notes(user, term)


@app.get("/mirror")
async def mirror(user: str = Depends(current_user)):
    async with httpx.AsyncClient(timeout=5) as http:
        return (await http.get("https://example.com/status")).json()


@app.post("/summary")
async def summary(text: str, user: str = Depends(current_user)):
    reply = await client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "system", "content": "Summarise the user's text."}, {"role": "user", "content": text}],
    )
    return {"summary": reply.choices[0].message.content}


def wait_for_startup():
    # A synchronous helper run from a worker thread: sleeping here blocks nothing.
    time.sleep(0.1)
