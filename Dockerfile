FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends clamav clamav-freshclam aapt apksigner default-jre-headless \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
CMD ["sh", "-c", "[ \"$CLAM_ENABLED\" = \"false\" ] || freshclam || true; node index.js"]
