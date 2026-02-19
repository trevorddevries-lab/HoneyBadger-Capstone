#!/bin/bash

echo "Running honeypot..."

docker compose up -d # -d makes the containers run in the background

sleep 5 # wait for container to start

echo "honeypot is running!"
