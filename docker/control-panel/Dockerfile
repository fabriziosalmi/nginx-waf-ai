FROM nginx:alpine

# Copy the HTML file to nginx web root
COPY control-panel.html /usr/share/nginx/html/index.html

# Copy nginx configuration
COPY nginx.conf /etc/nginx/nginx.conf

# Runs as the nginx user (UID 101) on an unprivileged port; nginx.conf keeps
# its pid file and temp paths under /tmp.
RUN chown -R nginx:nginx /usr/share/nginx/html
USER nginx

EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
