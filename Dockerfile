# Self-hostable ZeroTrace: API service (default) or Streamlit UI. No external calls are needed to run.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt requirements-api.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-api.txt
COPY . .
RUN useradd -m zt && chown -R zt /app
USER zt
EXPOSE 8000 8501
# API:  docker run -p 8000:8000 -e ZT_SIGNING_KEY=... zerotrace
# UI:   docker run -p 8501:8501 zerotrace streamlit run app.py --server.address 0.0.0.0
CMD ["uvicorn", "service.api_server:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
