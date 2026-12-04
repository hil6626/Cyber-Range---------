# 前端镜像：多阶段构建，Node 编译静态产物，Nginx 托管
FROM node:22-alpine AS build

WORKDIR /web
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.31-alpine
RUN apk upgrade --no-cache
COPY --from=build /web/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
