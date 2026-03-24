#!/bin/bash

echo "stopping all machines..."

docker stop cowrie_honeypot
docker stop attacker_machine
docker stop flask_app
docker stop mysql_db

docker ps

echo "machines stopped."