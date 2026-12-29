FROM python:3.12-slim
WORKDIR /app
COPY server.py /app/server.py
COPY .env.example /app/.env.example
ENV PYTHONUNBUFFERED=1
EXPOSE 8787
CMD ["python", "server.py"]
