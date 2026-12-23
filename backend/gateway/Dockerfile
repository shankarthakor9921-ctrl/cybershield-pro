FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY server.js /app/server.js
RUN mkdir -p /app/site && chown node:node /app/site
USER node
EXPOSE 8080
CMD ["node", "server.js"]

