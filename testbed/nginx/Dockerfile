FROM nginx:alpine

COPY nginx.conf /etc/nginx/nginx.conf

RUN mkdir -p /etc/nginx/certs

EXPOSE 80 443 8080

CMD ["nginx", "-g", "daemon off;"]
