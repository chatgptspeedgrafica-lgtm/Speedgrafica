FROM node:24-slim
WORKDIR /app
COPY --chown=node:node server.mjs storage.mjs ./
COPY --chown=node:node index.html ./
RUN mkdir -p /data && chown node:node /data
ENV DATA_DIR=/data PORT=3000 NODE_ENV=production
EXPOSE 3000
CMD ["sh","-c","chown node:node /data && exec runuser -u node -- node server.mjs"]
