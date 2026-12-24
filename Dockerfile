FROM node:24-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
RUN mkdir -p data
VOLUME ["/app/data"]
CMD ["npm", "start"]
