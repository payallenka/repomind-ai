import time

import requests
from fastapi import FastAPI

from app.db import get_user
from app.rag import answer, client

app = FastAPI()
history = []


@app.post("/ask")
async def ask(question: str):
    global history
    history.append(question)
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Answer this: {question}"}],
    )
    return {"answer": reply.choices[0].message.content}


@app.get("/summary")
def summary(question: str):
    return {"answer": answer(question)}


@app.get("/users/{user_id}")
async def user(user_id: str):
    time.sleep(1)
    data = requests.get("https://example.com/profile/" + user_id).json()
    try:
        return {"user": get_user(user_id), "profile": data}
    except:
        pass
