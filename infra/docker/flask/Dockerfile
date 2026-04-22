FROM ubuntu:latest

RUN apt update && apt install -y python3 python3-pip python3-venv

WORKDIR /app

# Create venv
RUN python3 -m venv venv

# Activate venv + install Flask
RUN ./venv/bin/pip install Flask
RUN ./venv/bin/pip install mysql-connector-python

COPY . .

CMD ["./venv/bin/python", "app.py"]