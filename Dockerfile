# 🐳 OmniData-X — one-file engine + verbatim sandbox chamber, zero runtime deps.
FROM python:3.12-slim

WORKDIR /app
COPY main.py sandbox_api.py ./

# Default run: print the verified counts and the CHECKS receipt.
CMD ["sh", "-c", "python main.py stats && python main.py verify"]
