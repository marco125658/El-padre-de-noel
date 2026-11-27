FROM ruby:3.3-slim
# WEBrick n'est plus inclus dans Ruby 3+
RUN gem install webrick --no-document
WORKDIR /app
COPY server.rb secret-santa.html admin.html ./
COPY photos ./photos
ENV PORT=10000 DATA_DIR=/data BEHIND_PROXY=1
EXPOSE 10000
CMD ["ruby", "server.rb"]
