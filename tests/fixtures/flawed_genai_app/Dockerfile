FROM python
COPY . /app
ENV OPENAI_API_KEY=sk-live-should-not-be-here
RUN pip install -r /app/requirements.txt
CMD ["uvicorn", "app.main:app"]
