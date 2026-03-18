#!/bin/bash

echo "Running honeypot..."

docker compose up -d # -d makes the containers run in the background

sleep 5 # wait for container to start

echo "honeypot is running!"


echo "Installing python modules"

python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt # installs requests and flask python stuff