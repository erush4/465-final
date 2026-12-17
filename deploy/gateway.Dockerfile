FROM nginx:1.30.9-alpine
COPY deploy/gateway.conf /etc/nginx/nginx.conf
ENTRYPOINT ["nginx", "-g", "daemon off;"]
