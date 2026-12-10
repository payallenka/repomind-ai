import chromadb
from openai import OpenAI

client = OpenAI(api_key="sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd")
collection = chromadb.Client().get_or_create_collection("docs")


def retrieve(question):
    return collection.query(query_texts=[question], n_results=5)


def answer(question):
    ctx = retrieve(question)
    completion = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Context: {ctx}\nQuestion: {question}"}],
    )
    return completion.choices[0].message.content
