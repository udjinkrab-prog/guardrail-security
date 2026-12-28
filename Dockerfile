FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV HOST=0.0.0.0
ENV PORT=8780
EXPOSE 8780
CMD ["python", "-m", "mvp.server"]
