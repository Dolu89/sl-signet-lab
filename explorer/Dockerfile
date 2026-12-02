# syntax=docker/dockerfile:1
FROM python:3.12-alpine
COPY lab_explorer.py /app/lab_explorer.py
USER nobody
EXPOSE 3002
CMD ["python3", "-u", "/app/lab_explorer.py"]
