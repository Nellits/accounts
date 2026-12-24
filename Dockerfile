FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY server/requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt
COPY server/ .
RUN useradd --system --create-home nellits && mkdir -p staticfiles && chown nellits staticfiles
USER nellits
EXPOSE 8080
CMD ["sh", "start.sh"]
